package merge

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

// The detection methods the merge gives that are not Wappalyzer's own rule kinds.
const (
	methodDNSRecord      = "dns_record"
	methodHTTP           = "http"
	methodPTR            = "ptr"
	methodEnvelopeFrom   = "envelope_from"
	methodASN            = "asn"
	methodCertificate    = "certificate"
	methodMailBanner     = "mail_banner"
	methodProbe          = "probe"
	methodDNSLabel       = "dns_label"
	methodDNS            = "dns"
	methodHTML           = "html"
	methodServerRegex    = "server_regex"
	methodPoweredByRegex = "powered_by_regex"
	methodGeneratorRegex = "generator_regex"
)

// Fingerprint identifies a row: the lowercase hex SHA-256 of the product key, service
// key, source, method, subject, matcher type, pattern and the canonical constraints,
// joined by a zero byte.
func (d Detection) Fingerprint() string {
	h := sha256.New()
	for i, part := range []string{d.ProductKey, d.ServiceKey, d.Source, d.Method, d.Subject, d.MatcherType, d.Pattern, canonicalJSON(d.Constraints)} {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalJSON writes a JSON value with object keys sorted and no insignificant
// whitespace; nothing at all is the empty object. A text that is not JSON stays as it is.
func canonicalJSON(raw json.RawMessage) string {
	if t := bytes.TrimSpace(raw); len(t) == 0 || string(t) == "null" {
		return "{}"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return string(raw)
	}
	return encode(v)
}

func encode(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err) // a value decoded from JSON always encodes
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// object gives the JSON object of the entries, keys sorted ("{}" when there are none).
func object(m map[string]any) json.RawMessage {
	if m == nil {
		m = map[string]any{}
	}
	return json.RawMessage(encode(m))
}

// detectionInput is what buildDetections needs of the merge so far.
type detectionInput struct {
	records      map[string][]source.Record
	decoded      *decoded
	keyOfName    map[string]string // an exact declared name → its product's key
	keyOfService map[string]string // a service key → the key of the product that holds it
	liveServices []liveService     // the registry services that are kept
}

// buildDetections turns every rule of every source into rows, with the rows no scanner
// evaluates marked. It returns the rows sorted and without repeats, the kinds of rule the
// Wappalyzer parser did not understand (as "<technology>: <kind>") and, for every product
// key, the records its rows came from.
func buildDetections(in detectionInput) ([]Detection, []string, []string, map[string][]SourceRef, error) {
	var rows []Detection
	var odd, without []string
	fail := func(src string, r source.Record, err error) error {
		return fmt.Errorf("merge: %s %s %q: %w", src, r.Kind, r.Key, err)
	}
	// productOf finds the product that declares a name; a rule without one makes no row and is reported.
	productOf := func(src string, r source.Record, name string) (string, bool) {
		if k, ok := in.keyOfName[name]; ok {
			return k, true
		}
		without = append(without, fmt.Sprintf("%s %s %q", src, r.Kind, r.Key))
		return "", false
	}

	for _, r := range sortedRecords(in.records[source.Wappalyzer]) {
		if r.Kind != kindWappalyzerTechnology {
			continue
		}
		t, err := in.decoded.technology(r)
		if err != nil {
			return nil, nil, nil, nil, fail(source.Wappalyzer, r, err)
		}
		pk, ok := productOf(source.Wappalyzer, r, r.Key)
		if !ok {
			continue
		}
		for _, kind := range t.notUnderstood {
			odd = append(odd, r.Key+": "+kind)
		}
		for _, rule := range t.tech.Rules {
			rows = append(rows, Detection{
				ProductKey: pk, Source: source.Wappalyzer, Method: rule.Method, Subject: rule.Subject, Pattern: rule.Pattern,
				Constraints: object(nil), Attributes: object(nil), Confidence: fraction(rule.Confidence),
				VersionCapture: rule.VersionCapture, Raw: rule.Raw, Evaluated: wappalyzer.Evaluated[rule.Method],
				RecordKind: r.Kind, RecordKey: r.Key,
			})
		}
	}

	for _, r := range sortedRecords(in.records[source.Custom]) {
		switch r.Kind {
		case custom.KindTechnology:
			t, err := custom.DecodeTechnology(r.Document)
			if err != nil {
				return nil, nil, nil, nil, fail(source.Custom, r, err)
			}
			if len(t.DNS) == 0 {
				continue
			}
			pk, ok := productOf(source.Custom, r, r.Key)
			if !ok {
				continue
			}
			for _, recordType := range sortedKeys(t.DNS) {
				for _, pattern := range t.DNS[recordType] {
					rows = append(rows, Detection{
						ProductKey: pk, Source: source.Custom, Method: methodDNS, Subject: recordType, Pattern: pattern,
						Constraints: object(nil), Attributes: object(nil), Raw: encode(map[string]string{recordType: pattern}),
						Evaluated: false, RecordKind: r.Kind, RecordKey: r.Key,
					})
				}
			}
		case custom.KindDNSSignal:
			s, err := custom.DecodeSignal(r.Document)
			if err != nil {
				return nil, nil, nil, nil, fail(source.Custom, r, err)
			}
			pk, ok := productOf(source.Custom, r, s.Technology)
			if !ok {
				continue
			}
			cons, attrs := map[string]any{}, map[string]any{}
			if len(s.Targets) > 0 {
				cons["targets"] = s.Targets
			}
			if len(s.TargetHosts) > 0 {
				cons["target_hosts"] = s.TargetHosts
			}
			if s.ServiceType != "" {
				attrs["service_type"] = s.ServiceType
			}
			conf := s.Confidence // the source struct cannot tell an absent confidence from 0, so 0 stays 0
			if len(s.Labels) == 0 {
				without = append(without, fmt.Sprintf("%s %s %q", source.Custom, r.Kind, r.Key))
			}
			types := slices.Clone(s.RecordTypes)
			slices.Sort(types)
			types = slices.Compact(types)
			for _, label := range s.Labels {
				rows = append(rows, Detection{
					ProductKey: pk, Source: source.Custom, Method: methodDNSLabel, Subject: strings.Join(types, ","), Pattern: label,
					Constraints: object(cons), Attributes: object(attrs), Confidence: &conf, Raw: string(compactJSON(r.Document)),
					Evaluated: true, RecordKind: r.Kind, RecordKey: r.Key,
				})
			}
		}
	}

	type servicePlace struct {
		source string
		key    string
		order  int
	}
	keptService := map[string]servicePlace{}
	for _, s := range in.liveServices {
		keptService[s.service.Key] = servicePlace{s.ref.Source, s.ref.Key, s.order}
	}

	for _, r := range sortedRecords(in.records[source.Local]) {
		switch r.Kind {
		case local.KindProduct:
			p, err := local.DecodeProduct(r.Document)
			if err != nil {
				return nil, nil, nil, nil, fail(source.Local, r, err)
			}
			pk, ok := productOf(source.Local, r, p.Name)
			if !ok {
				continue
			}
			// the four lists Go evaluates: the same row for each, the subject and method differ
			for _, l := range []struct {
				method, subject string
				patterns        []string
			}{
				{methodMailBanner, "smtp", p.BannerPatterns},
				{methodServerRegex, "Server", p.ServerPatterns},
				{methodPoweredByRegex, "X-Powered-By", p.PoweredByPatterns},
				{methodGeneratorRegex, "generator", p.GeneratorPatterns},
			} {
				for _, pattern := range l.patterns {
					rows = append(rows, Detection{
						ProductKey: pk, Source: source.Local, Method: l.method, Subject: l.subject, Pattern: pattern,
						Constraints: object(nil), Attributes: object(nil), Raw: pattern, Evaluated: true, RecordKind: r.Kind, RecordKey: r.Key,
					})
				}
			}
			for _, raw := range p.HTMLPatterns {
				text, conf, version := wappalyzer.SplitTags(raw)
				rows = append(rows, Detection{
					ProductKey: pk, Source: source.Local, Method: methodHTML, Pattern: text, VersionCapture: version,
					Constraints: object(nil), Attributes: object(nil), Confidence: fraction(conf), Raw: raw, Evaluated: true,
					RecordKind: r.Kind, RecordKey: r.Key,
				})
			}
			for i, svc := range p.Services {
				sk := strings.TrimSpace(svc.Key)
				if sk == "" || keptService[sk] != (servicePlace{source.Local, r.Key, i}) {
					continue
				}
				for _, x := range svc.DNSRules {
					cons, attrs := map[string]any{}, map[string]any{}
					setIf(cons, "case_sensitive", x.CaseSensitive)
					setIf(attrs, "priority", x.Priority)
					raw, err := json.Marshal(x)
					if err != nil {
						return nil, nil, nil, nil, fail(source.Local, r, err)
					}
					var conf *float64
					if x.Confidence > 0 {
						c := x.Confidence
						conf = &c
					}
					rows = append(rows, Detection{
						ProductKey: pk, ServiceKey: sk, Source: source.Local, Method: methodDNSRecord,
						Subject: x.RecordType + "/" + x.MatchField, MatcherType: x.MatcherType, Pattern: x.Pattern,
						Constraints: object(cons), Attributes: object(attrs), Confidence: conf, Raw: string(raw),
						Evaluated: true, RecordKind: r.Kind, RecordKey: r.Key,
					})
				}
			}
		}
	}

	regRows, regWithout, err := registryDetections(in)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	rows = append(rows, regRows...)
	without = append(without, regWithout...)

	rows = sortedDistinct(rows)
	slices.Sort(odd)
	odd = slices.Compact(odd)
	slices.Sort(without)
	without = slices.Compact(without)
	refs := map[string][]SourceRef{}
	for _, d := range rows {
		refs[d.ProductKey] = addSorted(refs[d.ProductKey], SourceRef{Source: d.Source, Kind: d.RecordKind, Key: d.RecordKey}, compareRefs)
	}
	return rows, odd, without, refs, nil
}

// registryDetections reads the rules of the services that are kept and live.
func registryDetections(in detectionInput) ([]Detection, []string, error) {
	type place struct {
		source string
		slug   string
		order  int
	}
	kept := map[string]place{}
	for _, s := range in.liveServices {
		kept[s.service.Key] = place{s.ref.Source, s.ref.Key, s.order}
	}
	var rows []Detection
	var without []string
	for _, r := range sortedRecords(in.records[source.Registry]) {
		if r.Kind != kindRegistryProvider {
			continue
		}
		p, err := in.decoded.provider(r)
		if err != nil {
			return nil, nil, fmt.Errorf("merge: %s %s %q: %w", source.Registry, r.Kind, r.Key, err)
		}
		for i, s := range p.Document.Services {
			if s.RemovedAt != "" || kept[s.Key] != (place{source.Registry, r.Key, i}) {
				continue
			}
			pk, ok := in.keyOfService[s.Key]
			if !ok {
				without = append(without, fmt.Sprintf("%s %s %q", source.Registry, r.Kind, r.Key))
				continue
			}
			add := func(lc registry.Lifecycle, rule any, d Detection, cons, attrs map[string]any, confidence float64) error {
				if lc.Status == registry.Removed {
					return nil
				}
				raw, err := json.Marshal(rule)
				if err != nil {
					return fmt.Errorf("merge: %s %s %q: %w", source.Registry, r.Kind, r.Key, err)
				}
				d.ProductKey, d.ServiceKey, d.Source = pk, s.Key, source.Registry
				d.Constraints, d.Attributes, d.Raw = object(cons), object(attrs), string(raw)
				d.Confidence, d.Evaluated = &confidence, true
				d.RecordKind, d.RecordKey = r.Kind, r.Key
				rows = append(rows, d)
				return nil
			}
			ev := s.Evidence
			for _, x := range ev.DNSRules {
				cons, attrs := map[string]any{}, map[string]any{}
				setIf(cons, "case_sensitive", x.CaseSensitive)
				setIf(attrs, "priority", x.Priority)
				setIf(attrs, "note", x.Note)
				setIf(attrs, "source_url", x.SourceURL)
				setIf(attrs, "source", string(x.Source))
				if err := add(x.Lifecycle, x, Detection{Method: methodDNSRecord, Subject: x.RecordType + "/" + x.MatchField, MatcherType: x.MatcherType, Pattern: x.Pattern}, cons, attrs, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.HTTPRules {
				subject := x.HTTPPart
				if x.HeaderName != "" {
					subject += ":" + x.HeaderName
				}
				cons, attrs := map[string]any{}, map[string]any{}
				setIf(cons, "path_scope", x.PathScope)
				setIf(cons, "case_sensitive", x.CaseSensitive)
				setIf(attrs, "priority", x.Priority)
				setIf(attrs, "note", x.Note)
				if err := add(x.Lifecycle, x, Detection{Method: methodHTTP, Subject: subject, MatcherType: x.MatcherType, Pattern: x.Pattern}, cons, attrs, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.PTRRules {
				if err := add(x.Lifecycle, x, Detection{Method: methodPTR, MatcherType: x.MatcherType, Pattern: x.Pattern}, nil, nil, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.EnvFromRules {
				if err := add(x.Lifecycle, x, Detection{Method: methodEnvelopeFrom, MatcherType: x.MatcherType, Pattern: x.Pattern}, nil, nil, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.ASNs {
				if err := add(x.Lifecycle, x, Detection{Method: methodASN, Pattern: "AS" + strconv.FormatUint(uint64(x.ASN), 10)}, nil, nil, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.CertificateIdentities {
				if err := add(x.Lifecycle, x, Detection{Method: methodCertificate, Subject: x.IdentityType, Pattern: x.IdentityValue}, nil, nil, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.BannerRules {
				attrs := map[string]any{}
				setIf(attrs, "priority", x.Priority)
				if err := add(x.Lifecycle, x, Detection{Method: methodMailBanner, Subject: x.Protocol, Pattern: x.Pattern}, nil, attrs, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
			for _, x := range ev.ProbeRules {
				cons, attrs := map[string]any{}, map[string]any{}
				setIf(cons, "kind", x.Kind)
				setIf(cons, "record_type", x.RecordType)
				setIf(attrs, "purpose", x.Purpose)
				if err := add(x.Lifecycle, x, Detection{Method: methodProbe, Subject: x.Label}, cons, attrs, x.Confidence); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	return rows, without, nil
}

// setIf sets a key only when the value is not the zero value (a false flag is not set).
func setIf[T comparable](m map[string]any, key string, v T) {
	var zero T
	if v != zero {
		m[key] = v
	}
}

// fraction turns a percentage tag into a fraction of 1; nil stays nil.
func fraction(n *int) *float64 {
	if n == nil {
		return nil
	}
	f := float64(*n) / 100
	return &f
}

func compactJSON(doc json.RawMessage) []byte {
	var b bytes.Buffer
	if err := json.Compact(&b, doc); err != nil {
		return doc
	}
	return b.Bytes()
}

// sortedDistinct sorts the rows and keeps the first of the rows with one fingerprint. The
// order is total (the sort keys of the result, then every other field), so no input order
// can change which row stays.
func sortedDistinct(rows []Detection) []Detection {
	type keyed struct {
		d  Detection
		fp string
	}
	ks := make([]keyed, len(rows))
	for i, d := range rows {
		ks[i] = keyed{d, d.Fingerprint()}
	}
	slices.SortFunc(ks, func(x, y keyed) int {
		a, b := x.d, y.d
		return cmp.Or(
			strings.Compare(a.ProductKey, b.ProductKey), strings.Compare(a.Method, b.Method), strings.Compare(a.Subject, b.Subject),
			strings.Compare(a.Pattern, b.Pattern), strings.Compare(a.ServiceKey, b.ServiceKey), strings.Compare(a.Source, b.Source),
			strings.Compare(a.MatcherType, b.MatcherType), strings.Compare(x.fp, y.fp),
			strings.Compare(a.RecordKind, b.RecordKind), strings.Compare(a.RecordKey, b.RecordKey),
			strings.Compare(a.Raw, b.Raw), strings.Compare(a.VersionCapture, b.VersionCapture),
			strings.Compare(string(a.Attributes), string(b.Attributes)), compareConfidence(a.Confidence, b.Confidence),
		)
	})
	ks = slices.CompactFunc(ks, func(a, b keyed) bool { return a.fp == b.fp })
	out := make([]Detection, len(ks))
	for i, k := range ks {
		out[i] = k.d
	}
	return out
}

func compareConfidence(a, b *float64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return cmp.Compare(*a, *b)
}
