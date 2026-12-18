package merge

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	namerules "github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
)

// evaluateNmapEntries evaluates every raw source = "nmap" record against the merged
// catalogue without ever mutating products, product_cpes, or product_nmap_aliases.
// It keeps approved ownership, inferred/diagnostic resolution, and ignore state
// strictly separate.
func evaluateNmapEntries(
	records map[string][]source.Record,
	products []Product,
	dupCPEs []CPECollision,
	dupAliases []NmapAliasCollision,
) ([]NmapEntry, []KeyNote) {
	nmapRecs := records[source.Nmap]
	if len(nmapRecs) == 0 {
		return nil, []KeyNote{}
	}

	ignores := map[[2]string]local.NmapIgnore{}
	for _, r := range records[source.Local] {
		if r.Kind == local.KindNmapIgnore && r.Key == local.NmapIgnoresKey {
			if items, err := local.DecodeNmapIgnores(r.Document); err == nil {
				for _, it := range items {
					ignores[[2]string{it.Kind, it.Key}] = it
				}
			}
		}
	}

	approvedCPE := map[string]string{}
	approvedAlias := map[string]string{}
	livingByKey := map[string]bool{}
	livingByNorm := map[string][]string{}
	addNorm := func(raw, key string) {
		n := namerules.Normalize(raw)
		if n == "" {
			return
		}
		if !slices.Contains(livingByNorm[n], key) {
			livingByNorm[n] = append(livingByNorm[n], key)
		}
	}
	for _, p := range products {
		livingByKey[p.Key] = true
		addNorm(p.Name, p.Key)
		for _, dn := range p.Names {
			addNorm(dn.Name, p.Key)
		}
		for _, al := range p.Aliases {
			addNorm(al.Name, p.Key)
		}
		for _, c := range p.CPEs {
			if k, err := cpe.NewProductKey(cmp.Or(c.Part, "a"), c.Vendor, c.Product); err == nil {
				approvedCPE[k.FormattedString()] = p.Key
			}
		}
		for _, a := range p.NmapAliases {
			approvedAlias[a.Normalized] = p.Key
		}
	}
	uniqueLivingByNorm := func(raw string) (string, bool) {
		n := namerules.Normalize(raw)
		if n == "" {
			return "", false
		}
		matches := livingByNorm[n]
		if len(matches) == 1 {
			return matches[0], true
		}
		return "", false
	}

	contestedCPE := map[string][]string{}
	for _, c := range dupCPEs {
		contestedCPE[c.CPE] = c.Products
	}
	contestedAlias := map[string][]string{}
	for _, a := range dupAliases {
		contestedAlias[a.Alias] = a.Products
	}

	entries := make([]NmapEntry, 0, len(nmapRecs))
	ignoredButMapped := []KeyNote{}

	for _, r := range sortedRecords(nmapRecs) {
		switch r.Kind {
		case nmap.KindCPE:
			doc, err := nmap.DecodeCPE(r.Document)
			if err != nil {
				continue
			}
			e := NmapEntry{
				Kind:             nmap.KindCPE,
				Key:              doc.CPE,
				DisplayName:      doc.CPEVendor + ":" + doc.CPEProduct,
				CPEVendor:        doc.CPEVendor,
				CPEProduct:       doc.CPEProduct,
				MatchCount:       doc.MatchCount,
				SoftmatchCount:   doc.SoftmatchCount,
				Services:         nonNilStrings(doc.Services),
				EvidenceLines:    nonNilEvidence(doc.EvidenceLines),
				SingleCPENames:   nonNilStrings(doc.SingleCPEProductNames),
				CoOccurringCPEs:  nonNilStrings(doc.CoOccurringCPEs),
				LinesWithDynamic: doc.LinesWithDynamicAppCPE,
			}
			if owner, ok := approvedCPE[doc.CPE]; ok {
				e.ApprovedProductKey = owner
				e.ApprovedVia = "cpe"
				e.Resolution = "approved"
			} else if owners, ok := contestedCPE[doc.CPE]; ok {
				e.Resolution = "contested"
				e.ResolutionDetail = "contested by products: " + strings.Join(owners, ", ")
			} else if suggested := suggestProductForCPE(doc, livingByKey, uniqueLivingByNorm); suggested != "" {
				e.Resolution = "inferred_name"
				e.InferredProductKey = suggested
			} else {
				e.Resolution = "unmatched"
			}
			if ig, ok := ignores[[2]string{e.Kind, e.Key}]; ok {
				e.Ignored = true
				e.IgnoreReason = ig.Reason
				e.IgnoreNote = ig.Note
				if e.ApprovedProductKey != "" {
					ignoredButMapped = append(ignoredButMapped, KeyNote{Key: e.Kind + ":" + e.Key, Name: e.ApprovedProductKey})
				}
			}
			entries = append(entries, e)

		case nmap.KindProductName:
			doc, err := nmap.DecodeProductName(r.Document)
			if err != nil {
				continue
			}
			e := NmapEntry{
				Kind:              nmap.KindProductName,
				Key:               doc.Normalized,
				DisplayName:       doc.Name,
				MatchCount:        doc.MatchCount,
				SoftmatchCount:    doc.SoftmatchCount,
				Services:          nonNilStrings(doc.Services),
				EvidenceLines:     nonNilEvidence(doc.EvidenceLines),
				SingleCPENames:    []string{},
				CoOccurringCPEs:   flattenCPESets(doc.DistinctCPESets),
				LinesWithNoAppCPE: doc.LinesWithNoAppCPE,
				LinesWithDynamic:  doc.LinesWithDynamicAppCPE,
				LinesWithMultiCPE: doc.LinesWithMultiAppCPE,
			}

			// Dimension 1: Approved ownership (strictly reflects product_nmap_aliases)
			if owner, ok := approvedAlias[doc.Normalized]; ok {
				e.ApprovedProductKey = owner
				e.ApprovedVia = "nmap_alias"
				e.Resolution = "approved"
			} else if owners, ok := contestedAlias[doc.Normalized]; ok {
				e.Resolution = "contested"
				e.ResolutionDetail = "contested by products: " + strings.Join(owners, ", ")
			} else {
				// Dimension 2: Strict per-line evidence analysis (never let partial/dynamic
				// evidence appear conclusive).
				e.Resolution, e.InferredProductKey, e.ResolutionDetail = classifyProductNameEvidence(
					doc, approvedCPE, contestedCPE, uniqueLivingByNorm,
				)
			}

			// Dimension 3: Orthogonal ignore state
			if ig, ok := ignores[[2]string{e.Kind, e.Key}]; ok {
				e.Ignored = true
				e.IgnoreReason = ig.Reason
				e.IgnoreNote = ig.Note
				if e.ApprovedProductKey != "" {
					ignoredButMapped = append(ignoredButMapped, KeyNote{Key: e.Kind + ":" + e.Key, Name: e.ApprovedProductKey})
				}
			}
			entries = append(entries, e)
		}
	}

	slices.SortFunc(entries, func(a, b NmapEntry) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Key, b.Key))
	})
	return entries, ignoredButMapped
}

func classifyProductNameEvidence(
	doc nmap.ProductNameRecord,
	approvedCPE map[string]string,
	contestedCPE map[string][]string,
	uniqueLivingByNorm func(string) (string, bool),
) (resolution, inferredKey, detail string) {
	if doc.LinesWithDynamicAppCPE > 0 {
		var dyn []string
		for _, el := range doc.EvidenceLines {
			for _, d := range el.DynamicAppCPEs {
				if !slices.Contains(dyn, d) {
					dyn = append(dyn, d)
				}
			}
		}
		return "ambiguous_evidence", "", fmt.Sprintf("%d match line(s) carry dynamic application CPE(s): %s", doc.LinesWithDynamicAppCPE, strings.Join(dyn, ", "))
	}
	if doc.LinesWithMultiAppCPE > 0 {
		return "ambiguous_evidence", "", fmt.Sprintf("%d match line(s) carry multiple co-occurring application CPEs", doc.LinesWithMultiAppCPE)
	}
	if len(doc.DistinctCPESets) > 1 {
		return "ambiguous_evidence", "", fmt.Sprintf("match lines split across %d distinct application CPEs: %s",
			len(doc.DistinctCPESets), strings.Join(flattenCPESets(doc.DistinctCPESets), ", "))
	}
	if len(doc.DistinctCPESets) == 1 && doc.LinesWithNoAppCPE > 0 {
		return "ambiguous_evidence", "", fmt.Sprintf("some lines carry %s while %d line(s) carry no application CPE",
			doc.DistinctCPESets[0][0], doc.LinesWithNoAppCPE)
	}
	if len(doc.DistinctCPESets) == 1 {
		soleCPE := doc.DistinctCPESets[0][0]
		if owners, ok := contestedCPE[soleCPE]; ok {
			return "ambiguous_evidence", "", fmt.Sprintf("unanimous CPE %s is contested by products: %s", soleCPE, strings.Join(owners, ", "))
		}
		if cpeOwner, ok := approvedCPE[soleCPE]; ok {
			if nameOwner, hasName := uniqueLivingByNorm(doc.Name); hasName && nameOwner != cpeOwner {
				return "disagreement", "", fmt.Sprintf("CPE %s belongs to %s, while product name matches %s", soleCPE, cpeOwner, nameOwner)
			}
			return "inferred_cpe", cpeOwner, ""
		}
		if nameOwner, hasName := uniqueLivingByNorm(doc.Name); hasName {
			return "inferred_name", nameOwner, ""
		}
		return "unmatched", "", ""
	}
	// Pure no-CPE product name (len(DistinctCPESets) == 0, no dynamic/multi CPEs).
	if nameOwner, hasName := uniqueLivingByNorm(doc.Name); hasName {
		return "inferred_name", nameOwner, ""
	}
	return "unmatched", "", ""
}

func suggestProductForCPE(
	doc nmap.CPERecord,
	livingByKey map[string]bool,
	uniqueLivingByNorm func(string) (string, bool),
) string {
	// 1. Exact product slug match on cpe_product (with underscores treated as spaces/hyphens).
	if p, ok := uniqueLivingByNorm(strings.ReplaceAll(doc.CPEProduct, "_", " ")); ok {
		return p
	}
	if slug := namerules.Slug(strings.ReplaceAll(doc.CPEProduct, "_", " ")); slug != "" && livingByKey[slug] {
		return slug
	}
	// 2. Unanimous suggestion across unambiguous single-CPE product names.
	var found string
	for _, n := range doc.SingleCPEProductNames {
		p, ok := uniqueLivingByNorm(n)
		if !ok {
			continue
		}
		if found == "" {
			found = p
		} else if found != p {
			return ""
		}
	}
	return found
}

func flattenCPESets(sets [][]string) []string {
	var out []string
	for _, s := range sets {
		for _, c := range s {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	slices.Sort(out)
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilEvidence(s []nmap.EvidenceLine) []nmap.EvidenceLine {
	if s == nil {
		return []nmap.EvidenceLine{}
	}
	return s
}
