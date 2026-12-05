package execution

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/vladislavsolodki/configverity/internal/protocol"
)

// junitReport tracks document structure and only retains case IDs and statuses.
// Messages, output and other potentially sensitive text stay out of evidence.
type junitReport struct {
	outcomes  map[string]string
	stack     []xml.Name
	caseID    string
	outcome   string
	caseDepth int
	root      bool
}

// junit accepts bounded UTF-8 JUnit XML and refuses ambiguous case identities
// or outcomes before the caller can use them as assertion evidence.
func junit(data []byte) (map[string]string, error) {
	if !utf8.Valid(data) || len(data) > protocol.DocumentLimit {
		return nil, errors.New("invalid JUnit document")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	report := junitReport{outcomes: map[string]string{}}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("malformed JUnit document")
		}
		if err := report.consume(token); err != nil {
			return nil, err
		}
	}
	if !report.root || len(report.stack) > 0 {
		return nil, errors.New("incomplete JUnit report")
	}
	return report.outcomes, nil
}

// consume records an outcome only when its complete case closes, rejecting repeated identities.
func (report *junitReport) consume(token xml.Token) error {
	switch element := token.(type) {
	case xml.Directive:
		return errors.New("JUnit directives are forbidden")
	case xml.CharData:
		if len(report.stack) == 0 && len(bytes.Trim(element, " \t\r\n")) != 0 {
			return errors.New("unexpected text outside JUnit root")
		}
	case xml.StartElement:
		if err := report.start(element); err != nil {
			return err
		}
		report.stack = append(report.stack, element.Name)
	case xml.EndElement:
		if report.caseDepth > 0 && report.caseDepth == len(report.stack) {
			if _, exists := report.outcomes[report.caseID]; exists {
				return errors.New("duplicate JUnit case identity")
			}
			report.outcomes[report.caseID] = report.outcome
			report.caseDepth = 0
		}
		report.stack = report.stack[:len(report.stack)-1]
	}
	return nil
}

// start applies structural bounds and recognizes outcomes only at the case's immediate child depth.
func (report *junitReport) start(element xml.StartElement) error {
	depth := len(report.stack)
	if depth >= protocol.DepthLimit || len(element.Attr) > 32 {
		return errors.New("JUnit document exceeds structural limits")
	}
	if err := validateXMLAttributes(element.Attr); err != nil {
		return err
	}
	if depth == 0 {
		if report.root || !isJUnitRoot(element.Name) {
			return errors.New("unsupported JUnit root")
		}
		report.root = true
	}
	if element.Name.Space != "" {
		return errors.New("unsupported JUnit element namespace")
	}
	if element.Name.Local == "testcase" {
		return report.startCase(element)
	}
	if report.caseDepth > 0 && depth == report.caseDepth {
		return report.recordCaseOutcome(element.Name.Local)
	}
	return nil
}

// isJUnitRoot accepts only the unqualified suite elements recognized by the evidence protocol.
func isJUnitRoot(name xml.Name) bool {
	return name.Space == "" && (name.Local == "testsuite" || name.Local == "testsuites")
}

// validateXMLAttributes rejects duplicate names before identity fields can be read ambiguously.
func validateXMLAttributes(attributes []xml.Attr) error {
	names := map[xml.Name]bool{}
	for _, attribute := range attributes {
		if names[attribute.Name] {
			return errors.New("duplicate JUnit attribute")
		}
		names[attribute.Name] = true
	}
	return nil
}

// startCase admits a case only within the suite tree and constructs the bounded classname#name identity.
func (report *junitReport) startCase(element xml.StartElement) error {
	depth := len(report.stack)
	outsideSuiteTree := slices.ContainsFunc(report.stack, func(name xml.Name) bool { return !isJUnitRoot(name) })
	if report.caseDepth != 0 || depth == 0 || report.stack[depth-1].Local != "testsuite" ||
		outsideSuiteTree || len(report.outcomes) >= protocol.CollectionMax {
		return errors.New("invalid JUnit case placement or limit")
	}
	class := xmlAttribute(element.Attr, "classname")
	name := xmlAttribute(element.Attr, "name")
	if name == "" || strings.Contains(class, "#") || len(name)+len(class) > 512 {
		return errors.New("invalid JUnit case identity")
	}
	report.caseID, report.caseDepth, report.outcome = class+"#"+name, depth+1, "pass"
	return nil
}

// xmlAttribute selects only an unqualified attribute so namespaced metadata cannot supply a case identity.
func xmlAttribute(attributes []xml.Attr, name string) string {
	for _, attribute := range attributes {
		if attribute.Name.Space == "" && attribute.Name.Local == name {
			return attribute.Value
		}
	}
	return ""
}

// recordCaseOutcome refuses conflicting status children instead of choosing one arbitrarily.
func (report *junitReport) recordCaseOutcome(element string) error {
	status := map[string]string{"failure": "fail", "error": "error", "skipped": "skipped"}[element]
	if status == "" {
		return nil
	}
	if report.outcome != "pass" {
		return errors.New("ambiguous JUnit case outcome")
	}
	report.outcome = status
	return nil
}
