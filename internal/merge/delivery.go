package merge

import "github.com/pulsarpoint/pulsarcatalog/internal/sources/local"

// selfHostedCategoryIDs are the Wappalyzer/catalogue category IDs whose products represent
// self-hosted infrastructure or server applications (or hybrid when saas = true).
var selfHostedCategoryIDs = map[int]bool{
	1:  true, // CMS
	2:  true, // Message boards
	3:  true, // Database managers
	8:  true, // Wikis
	9:  true, // Hosting panels
	11: true, // Blogs
	13: true, // Issue trackers
	18: true, // Web frameworks
	21: true, // LMS
	22: true, // Web servers
	23: true, // Caching
	27: true, // Programming languages
	28: true, // Operating systems
	30: true, // Webmail
	33: true, // Web server extensions
	34: true, // Databases
	37: true, // Network devices
	38: true, // Media servers
	44: true, // CI
	45: true, // Control systems
	46: true, // Remote access
	50: true, // DMS
	60: true, // Containers
	64: true, // Reverse proxies
}

// computeDelivery derives a product's authoritative delivery classification using the
// deterministic 5-step precedence:
//  1. Explicit localOverride wins.
//  2. Protocol products (p.Protocol) -> protocol.
//  3. Products backed by one or more services -> managed_service.
//  4. Products without services and with no categories -> self_hosted.
//  5. Products with any category in selfHostedCategoryIDs -> hybrid if saas=true, else
//     self_hosted; all other categorized products -> web_tech.
func computeDelivery(p Product, localOverride string) string {
	if localOverride != "" {
		return localOverride
	}
	if p.Protocol {
		return local.DeliveryProtocol
	}
	if len(p.Services) > 0 {
		return local.DeliveryManagedService
	}
	if len(p.Categories) == 0 {
		return local.DeliverySelfHosted
	}
	for _, id := range p.Categories {
		if selfHostedCategoryIDs[id] {
			if p.SaaS != nil && *p.SaaS {
				return local.DeliveryHybrid
			}
			return local.DeliverySelfHosted
		}
	}
	return local.DeliveryWebTech
}
