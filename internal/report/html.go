package report

import (
	_ "embed"
	"html/template"
	"io"
	"sort"

	"aws-infra-auditor/internal/finding"
)

//go:embed template.html
var htmlSrc string

var htmlTmpl = template.Must(template.New("report").Parse(htmlSrc))

type sevCount struct {
	Name  string
	Count int
	Color template.CSS
}

// Colors per severity, in display order.
var sevOrder = []sevCount{
	{Name: "CRITICAL", Color: "#b91c1c"},
	{Name: "HIGH", Color: "#ea580c"},
	{Name: "MEDIUM", Color: "#ca8a04"},
	{Name: "LOW", Color: "#2563eb"},
}

var sevColor = map[string]template.CSS{}

func init() {
	for _, s := range sevOrder {
		sevColor[s.Name] = s.Color
	}
}

type findingView struct {
	finding.Finding
	SevName  string
	SevColor template.CSS
}

type resourceView struct {
	finding.Resource
	Tags string
}

type pageData struct {
	finding.Report
	Date      string
	Severity  []sevCount
	Items     []findingView
	Inventory []resourceView
}

func WriteHTML(w io.Writer, r finding.Report) error {
	d := pageData{Report: r, Date: r.GeneratedAt.Format("2006-01-02 15:04:05 MST")}
	for _, s := range sevOrder {
		s.Count = r.Summary[s.Name]
		d.Severity = append(d.Severity, s)
	}
	for _, f := range r.Findings {
		n := f.Severity.String()
		d.Items = append(d.Items, findingView{f, n, sevColor[n]})
	}
	for _, res := range r.Resources {
		d.Inventory = append(d.Inventory, resourceView{res, formatTags(res.Tags)})
	}
	return htmlTmpl.Execute(w, d)
}

func formatTags(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := ""
	for i, k := range keys {
		if i > 0 {
			s += ", "
		}
		s += k + "=" + m[k]
	}
	return s
}
