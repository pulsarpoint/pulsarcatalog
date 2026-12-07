package publish

import "regexp"

// regexMethods are the methods whose pattern is always a Go regular expression; a rule of
// any other method is one when its matcher type is "regex".
var regexMethods = map[string]bool{"server_regex": true, "powered_by_regex": true, "generator_regex": true, "mail_banner": true}

// goCheck compiles the pattern of every rule that is a regular expression, as PulsarProtect
// will. A rule Go cannot compile is left out of the snapshot and listed with the compiler's
// message, so one bad rule of a source never stops a publish. Both lists keep the rules'
// order and are never nil.
func goCheck(rules []Rule) ([]Rule, []LeftOutRule) {
	kept := make([]Rule, 0, len(rules))
	left := []LeftOutRule{}
	for _, r := range rules {
		if regexMethods[r.Method] || r.MatcherType == "regex" {
			if _, err := regexp.Compile(r.Pattern); err != nil {
				left = append(left, LeftOutRule{Product: r.Product, Source: r.Source, Method: r.Method, Pattern: r.Pattern, Error: err.Error()})
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept, left
}
