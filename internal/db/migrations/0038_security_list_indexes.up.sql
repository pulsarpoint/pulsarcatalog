-- 0038 up: the indexes the security lists' tables read (GET /api/security-lists/{key}). A walk
-- of the first two answers a first page of the list's default order and the last three answer
-- a CVE id typed as a prefix (the ~>=~ and ~<~ range of text_pattern_ops, as sec_cves_id_prefix
-- does for the CVE list). No data changes: an index is built from the rows.
-- sec_cves_published holds only the published CVEs; the CVE list table shows the rejected too.
CREATE INDEX sec_cves_listed ON sec_cves (published_at DESC NULLS LAST, id);
CREATE INDEX sec_nvd_modified ON sec_nvd (modified_at DESC NULLS LAST, cve_id);
CREATE INDEX sec_nvd_id_prefix ON sec_nvd (cve_id text_pattern_ops);
CREATE INDEX sec_epss_id_prefix ON sec_epss (cve_id text_pattern_ops);
CREATE INDEX sec_exploits_id_prefix ON sec_exploits (source, cve_id text_pattern_ops);
