package names_test

import (
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/names"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"SendGrid": "sendgrid", "  Plain   PRODUCT ": "plain product", "Café": "café" /* e + combining accent becomes one letter */, "ＡＢＣ": "abc",
	} {
		if got := names.Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"Apache HTTP Server": "apache-http-server", "Microsoft ASP.NET": "microsoft-asp-net", "titan.sending": "titan-sending",
		"Spin.js": "spin-js", "spin.js": "spin-js", "日本語": "tech",
	} {
		if got := names.Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
}
