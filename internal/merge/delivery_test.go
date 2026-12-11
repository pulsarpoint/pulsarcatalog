package merge

import (
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

func TestComputeDelivery(t *testing.T) {
	tTrue := true
	tFalse := false

	cases := []struct {
		name     string
		product  Product
		override string
		want     string
	}{
		{
			name:     "explicit override beats protocol, service, categories, and saas",
			product:  Product{Protocol: true, Services: []Service{{Key: "x.svc"}}, Categories: []int{22}, SaaS: &tTrue},
			override: local.DeliveryWebTech,
			want:     local.DeliveryWebTech,
		},
		{
			name:    "protocol flag gives protocol",
			product: Product{Protocol: true, Categories: []int{19}},
			want:    local.DeliveryProtocol,
		},
		{
			name:    "service-backed product gives managed_service",
			product: Product{Services: []Service{{Key: "aws.elb"}}, Categories: []int{22}},
			want:    local.DeliveryManagedService,
		},
		{
			name:    "category-less server product without service gives self_hosted",
			product: Product{Name: "OpenSSH"},
			want:    local.DeliverySelfHosted,
		},
		{
			name:    "mixed categories with any self-hosted category gives self_hosted when not saas",
			product: Product{Name: "Express", Categories: []int{10, 18, 22}, SaaS: &tFalse},
			want:    local.DeliverySelfHosted,
		},
		{
			name:    "self-hosted category with saas=true gives hybrid",
			product: Product{Name: "WordPress", Categories: []int{1, 11}, SaaS: &tTrue},
			want:    local.DeliveryHybrid,
		},
		{
			name:    "mixed categories with self-hosted category and saas=true gives hybrid",
			product: Product{Name: "Asana", Categories: []int{13, 32}, SaaS: &tTrue},
			want:    local.DeliveryHybrid,
		},
		{
			name:    "web-tech category with saas=false gives web_tech",
			product: Product{Name: "core-js", Categories: []int{59}, SaaS: &tFalse},
			want:    local.DeliveryWebTech,
		},
		{
			name:    "web-tech category with saas=true stays web_tech",
			product: Product{Name: "Google Analytics", Categories: []int{10}, SaaS: &tTrue},
			want:    local.DeliveryWebTech,
		},
		{
			name:    "ecommerce category without override gives web_tech",
			product: Product{Name: "Shopify", Categories: []int{6}, SaaS: &tTrue},
			want:    local.DeliveryWebTech,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := computeDelivery(tc.product, tc.override); got != tc.want {
				t.Errorf("computeDelivery() = %q, want %q", got, tc.want)
			}
		})
	}
}
