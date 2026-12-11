package azurecsaf

import (
	"cmp"
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/samber/lo"
	"github.com/samber/oops"
	bolt "go.etcd.io/bbolt"

	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/log"
	"github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/utils"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
)

const (
	csafDir = "azure-csaf-vex"

	// platformProduct is the product in product_tree.branches that Azure Linux 4.0 packages are related to.
	// Documents also have Azure Linux 3.0 and CBL-Mariner products, which are skipped
	// because pkg/vulnsrc/azure reads them from OVAL.
	platformProduct = "Azure Linux 4.0"
	osVersion       = "4.0"
)

var (
	platformName = bucket.NewAzureLinux(osVersion).Name()

	source = types.DataSource{
		ID:   vulnerability.AzureCSAFVEX,
		Name: "Azure Linux CSAF VEX",
		URL:  "https://msrc.microsoft.com/csaf/vex/",
	}
)

type VulnSrc struct {
	dbc    db.Operation
	logger *log.Logger
}

func NewVulnSrc() VulnSrc {
	return VulnSrc{
		dbc:    db.Config{},
		logger: log.WithPrefix("azure-csaf"),
	}
}

func (vs VulnSrc) Name() types.SourceID {
	return source.ID
}

func (vs VulnSrc) Update(dir string) error {
	rootDir := filepath.Join(dir, "vuln-list", csafDir)
	eb := oops.In("azure-csaf").With("root_dir", rootDir)

	cveDocs := make(map[string][]cveDocument)
	err := utils.FileWalk(rootDir, func(r io.Reader, path string) error {
		var adv csaf.Advisory
		if err := json.NewDecoder(r).Decode(&adv); err != nil {
			vs.logger.Warn("Skipping invalid document", log.FilePath(path), log.Err(err))
			return nil
		}
		for _, doc := range vs.parseAdvisory(path, adv) {
			cveDocs[doc.cveID] = append(cveDocs[doc.cveID], doc)
		}
		return nil
	})
	if err != nil {
		return eb.Wrapf(err, "walk error")
	}

	docs := vs.newestDocuments(cveDocs)
	err = vs.dbc.BatchUpdate(func(tx *bolt.Tx) error {
		return vs.commit(tx, docs)
	})
	if err != nil {
		return eb.Wrapf(err, "batch update error")
	}
	return nil
}

// newestDocuments keeps one document per CVE.
// MSRC can publish a CVE in two year folders, such as 2023/msrc_cve-2023-1386.json and 2025/msrc_cve-2023-1386.json.
// The document with the latest current_release_date is used as a whole and the others are dropped,
// because the newer document replaces the older one. The packages of the older documents are not merged in.
// A package that the newest document no longer lists is not affected, so it must not get an advisory from an older one.
func (vs VulnSrc) newestDocuments(cveDocs map[string][]cveDocument) map[string]cveDocument {
	docs := make(map[string]cveDocument, len(cveDocs))
	for cveID, cds := range cveDocs {
		doc := slices.MaxFunc(cds, compareDocuments)
		if len(cds) > 1 {
			vs.logger.Warn("CVE has more than one document, using the newest one",
				log.String("cve_id", cveID), log.String("used", doc.path),
				log.Any("paths", lo.Map(cds, func(d cveDocument, _ int) string { return d.path })))
		}
		docs[cveID] = doc
	}
	return docs
}

func (vs VulnSrc) commit(tx *bolt.Tx, docs map[string]cveDocument) error {
	if err := vs.dbc.PutDataSource(tx, platformName, source); err != nil {
		return oops.Wrapf(err, "failed to put data source")
	}

	for cveID, doc := range docs {
		for pkgName, status := range doc.packages {
			adv, ok := status.advisory()
			if !ok {
				continue
			}

			eb := oops.With("cve_id", cveID).With("package_name", pkgName).With("file_path", doc.path)
			// A pointer is passed, because only *types.Advisory marshals Status.
			if err := vs.dbc.PutAdvisoryDetail(tx, cveID, pkgName, []string{platformName}, &adv); err != nil {
				return eb.Wrapf(err, "failed to save advisory detail")
			}
			if err := vs.dbc.PutVulnerabilityID(tx, cveID); err != nil {
				return eb.Wrapf(err, "failed to save the vulnerability ID")
			}
		}

		if doc.detail.Severity == types.SeverityUnknown {
			continue
		}
		if err := vs.dbc.PutVulnerabilityDetail(tx, cveID, source.ID, doc.detail); err != nil {
			return oops.With("cve_id", cveID).With("file_path", doc.path).Wrapf(err, "failed to save vulnerability detail")
		}
	}
	return nil
}

// cveDocument is the Azure Linux 4.0 part of one CVE in one document.
type cveDocument struct {
	cveID       string
	path        string
	releaseDate time.Time
	detail      types.VulnerabilityDetail
	packages    map[string]*packageStatus
}

// compareDocuments compares current_release_date and then the path.
// Equal dates are not expected, and the later path is then the later year folder.
func compareDocuments(a, b cveDocument) int {
	return cmp.Or(a.releaseDate.Compare(b.releaseDate), cmp.Compare(a.path, b.path))
}

// packageStatus collects the statuses of all builds of one package in one CVE.
type packageStatus struct {
	vendorFix          string
	fixed              string
	knownAffected      bool
	underInvestigation bool
}

// advisory converts the statuses into an advisory.
// The fixed version is the vendor_fix version, and the fixed product is used only when there is no vendor_fix.
// MSRC documents the vendor_fix version as the fixed one,
// and the fixed product is often a build that is still vulnerable.
// under_investigation counts only when the package has no other status,
// because builds under investigation are older than the affected ones.
// A package that is only known_not_affected gets no advisory.
func (s packageStatus) advisory() (types.Advisory, bool) {
	switch {
	case s.vendorFix != "":
		return types.Advisory{FixedVersion: s.vendorFix}, true
	case s.fixed != "":
		return types.Advisory{FixedVersion: s.fixed}, true
	case s.knownAffected:
		return types.Advisory{Status: types.StatusAffected}, true
	case s.underInvestigation:
		return types.Advisory{Status: types.StatusUnderInvestigation}, true
	}
	return types.Advisory{}, false
}

func (vs VulnSrc) parseAdvisory(path string, adv csaf.Advisory) []cveDocument {
	logger := vs.logger.With(log.FilePath(path))
	if adv.ProductTree == nil {
		logger.Warn("Skipping document without product_tree")
		return nil
	}

	products := parseProducts(logger, adv.ProductTree)
	if len(products) == 0 {
		return nil
	}

	// A document without a valid date loses to its twin in another year folder, if there is one.
	var date string
	if doc := adv.Document; doc != nil && doc.Tracking != nil {
		date = lo.FromPtr(doc.Tracking.CurrentReleaseDate)
	}
	releaseDate, err := time.Parse(time.RFC3339, date)
	if err != nil {
		logger.Warn("Invalid current_release_date", log.String("date", date), log.Err(err))
	}

	var docs []cveDocument
	for _, vuln := range adv.Vulnerabilities {
		if vuln == nil || vuln.CVE == nil {
			logger.Warn("Skipping vulnerability without CVE ID")
			continue
		}
		cveID := string(*vuln.CVE)
		docs = append(docs, cveDocument{
			cveID:       cveID,
			path:        path,
			releaseDate: releaseDate,
			detail:      parseScore(vuln, products),
			packages:    parseStatuses(logger.With(log.String("cve_id", cveID)), vuln, products),
		})
	}
	return docs
}

// parseProducts returns the Azure Linux 4.0 products by the ID of their relationship,
// which product_status and remediations refer to.
func parseProducts(logger *log.Logger, tree *csaf.ProductTree) map[csaf.ProductID]product {
	names := make(map[csaf.ProductID]string)
	platformIDs := make(map[csaf.ProductID]struct{})
	walkBranches(tree.Branches, func(p *csaf.FullProductName) {
		id, name := lo.FromPtr(p.ProductID), lo.FromPtr(p.Name)
		if id == "" {
			return
		}
		names[id] = name
		if name == platformProduct {
			platformIDs[id] = struct{}{}
		}
	})

	products := make(map[csaf.ProductID]product)
	for _, rel := range lo.FromPtr(tree.RelationShips) {
		if rel == nil || rel.FullProductName == nil {
			continue
		}
		if _, ok := platformIDs[lo.FromPtr(rel.RelatesToProductReference)]; !ok {
			continue
		}

		ref := lo.FromPtr(rel.ProductReference)
		name, ok := names[ref]
		if !ok {
			logger.Warn("Skipping relationship to an unknown product", log.String("product_reference", string(ref)))
			continue
		}

		p, err := parseProductName(name)
		if err != nil {
			logger.Warn("Skipping product", log.Err(err))
			continue
		}
		products[lo.FromPtr(rel.FullProductName.ProductID)] = p
	}
	return products
}

func walkBranches(branches csaf.Branches, fn func(*csaf.FullProductName)) {
	for _, b := range branches {
		if b == nil {
			continue
		}
		if b.Product != nil {
			fn(b.Product)
		}
		walkBranches(b.Branches, fn)
	}
}

// parseScore returns the severity, vector and base score of the CVSS v3 score that covers an Azure Linux 4.0 product.
// If several scores cover such products, the one with the highest severity is used.
func parseScore(vuln *csaf.Vulnerability, products map[csaf.ProductID]product) types.VulnerabilityDetail {
	var detail types.VulnerabilityDetail
	for _, score := range vuln.Scores {
		if score == nil || score.CVSS3 == nil || score.CVSS3.BaseSeverity == nil {
			continue
		}
		if !lo.ContainsBy(lo.FromPtr(score.Products), func(id *csaf.ProductID) bool {
			_, ok := products[lo.FromPtr(id)]
			return ok
		}) {
			continue
		}
		// gocsaf accepts only the CVSS v3 severities, and NONE is the only one that Trivy does not have.
		severity, err := types.NewSeverity(string(*score.CVSS3.BaseSeverity))
		if err != nil || severity <= detail.Severity {
			continue
		}
		detail = types.VulnerabilityDetail{
			Severity:     severity,
			CvssVectorV3: string(lo.FromPtr(score.CVSS3.VectorString)),
			CvssScoreV3:  lo.FromPtr(score.CVSS3.BaseScore),
		}
	}
	return detail
}

func parseStatuses(logger *log.Logger, vuln *csaf.Vulnerability, products map[csaf.ProductID]product) map[string]*packageStatus {
	statuses := make(map[string]*packageStatus)
	forEachProduct := func(ids *csaf.Products, fn func(product, *packageStatus)) {
		for _, id := range lo.FromPtr(ids) {
			p, ok := products[lo.FromPtr(id)]
			if !ok {
				continue
			}
			if _, ok := statuses[p.pkgName]; !ok {
				statuses[p.pkgName] = &packageStatus{}
			}
			fn(p, statuses[p.pkgName])
		}
	}

	ps := lo.FromPtr(vuln.ProductStatus)
	forEachProduct(ps.Fixed, func(p product, s *packageStatus) {
		s.fixed = higherVersion(logger, p.pkgName, s.fixed, p.version)
	})
	forEachProduct(ps.KnownAffected, func(_ product, s *packageStatus) {
		s.knownAffected = true
	})
	forEachProduct(ps.UnderInvestigation, func(_ product, s *packageStatus) {
		s.underInvestigation = true
	})
	// A package that is only known_not_affected keeps an empty status, which gives no advisory.
	forEachProduct(ps.KnownNotAffected, func(product, *packageStatus) {})

	for _, rem := range vuln.Remediations {
		if rem == nil || lo.FromPtr(rem.Category) != csaf.CSAFRemediationCategoryVendorFix {
			continue
		}
		details := lo.FromPtr(rem.Details)
		ver, err := parseVendorFix(details)
		forEachProduct(rem.ProductIds, func(p product, s *packageStatus) {
			if err != nil {
				logger.Warn("Skipping vendor_fix", log.String("package_name", p.pkgName), log.Err(err))
				return
			}
			s.vendorFix = higherVersion(logger, p.pkgName, s.vendorFix, ver)
		})
	}
	return statuses
}
