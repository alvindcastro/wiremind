package api

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"wiremind/docs"
	"wiremind/internal/masking"
	"wiremind/internal/models"
	"wiremind/internal/queue"
)

type schema struct {
	Ref        string            `yaml:"$ref"`
	Type       string            `yaml:"type"`
	Format     string            `yaml:"format"`
	AllOf      []schema          `yaml:"allOf"`
	Items      *schema           `yaml:"items"`
	Properties map[string]schema `yaml:"properties"`
}

// contractTypes is what the server encodes for each schema in docs/openapi.yaml.
var contractTypes = map[string]any{
	"HealthResponse":       healthResponse{},
	"WorkerHealth":         queue.WorkerSnapshot{},
	"DiskHealth":           diskHealth{},
	"ComponentError":       componentError{},
	"Job":                  models.Job{},
	"JobFindings":          models.JobFindings{},
	"AnalysisRun":          models.AnalysisRun{},
	"Finding":              models.Finding{},
	"DeliveryState":        models.DeliveryState{},
	"DeliveryAttempt":      models.DeliveryAttempt{},
	"DeliverySummary":      models.DeliverySummary{},
	"EnrichedFlow":         models.EnrichedFlow{},
	"Flow":                 models.Flow{},
	"FlowHealth":           models.FlowHealth{},
	"ThreatContext":        models.ThreatContext{},
	"GeoInfo":              models.GeoInfo{},
	"IOCMatch":             models.IOCMatch{},
	"ThreatIntelResult":    models.ThreatIntelResult{},
	"EnrichedDNSEvent":     models.EnrichedDNSEvent{},
	"DNSEvent":             models.DNSEvent{},
	"DNSQuestion":          models.DNSQuestion{},
	"DNSAnswer":            models.DNSAnswer{},
	"EnrichedTLSEvent":     models.EnrichedTLSEvent{},
	"TLSEvent":             models.TLSEvent{},
	"EnrichedHTTPEvent":    models.EnrichedHTTPEvent{},
	"HTTPEvent":            models.HTTPEvent{},
	"EnrichedICMPEvent":    models.EnrichedICMPEvent{},
	"ICMPEvent":            models.ICMPEvent{},
	"IOCEntry":             models.IOCEntry{},
	"CaptureJob":           models.CaptureJob{},
	"MaskedJob":            masking.Job{},
	"MaskedThreat":         masking.Threat{},
	"MaskedFlow":           masking.Flow{},
	"MaskedDNSEvent":       masking.DNSEvent{},
	"MaskedTLSEvent":       masking.TLSEvent{},
	"MaskedHTTPEvent":      masking.HTTPEvent{},
	"MaskedICMPEvent":      masking.ICMPEvent{},
	"MaskedFinding":        masking.Finding{},
	"MaskedTally":          tally{},
	"MaskedNameCount":      nameCount{},
	"MaskedEvidenceCounts": models.EvidenceCounts{},
	"MaskedOverview":       captureOverview{},
	"MaskedHost":           hostReport{},
	"MaskedFlowDetail":     flowDetail{},
}

// uncheckedSchemas have no named Go type to compare with.
var uncheckedSchemas = []string{
	"EvidenceJobID",                                                     // a string
	"AnalysisRunCreate", "DeliveryStateUpdate", "DeliveryAttemptCreate", // request bodies
	"MaskedJobList", "MaskedFlowPage", "MaskedEventPage", "MaskedFindingPage", // pages of a checked type
}

// The UI generates its types from the contract. A field that is named differently there
// shows up as an empty column, not as an error.
func TestSchemasMatchWhatTheServerSends(t *testing.T) {
	var spec struct {
		Components struct {
			Schemas map[string]schema `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(docs.OpenAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	schemas := spec.Components.Schemas

	var properties func(s schema) map[string]schema
	properties = func(s schema) map[string]schema {
		if s.Ref != "" {
			return properties(schemas[refName(s.Ref)])
		}
		all := map[string]schema{}
		for _, part := range s.AllOf {
			for name, property := range properties(part) {
				all[name] = property
			}
		}
		for name, property := range s.Properties {
			all[name] = property
		}
		return all
	}

	var compare func(path string, s schema, goType reflect.Type)
	compareFields := func(path string, s schema, goType reflect.Type) {
		documented := properties(s)
		for name, field := range jsonFields(goType) {
			property, ok := documented[name]
			if !ok {
				t.Errorf("%s.%s is sent but missing from the contract", path, name)
				continue
			}
			compare(path+"."+name, property, field)
		}
		for name := range documented {
			if _, ok := jsonFields(goType)[name]; !ok {
				t.Errorf("%s.%s is in the contract but never sent", path, name)
			}
		}
	}
	compare = func(path string, s schema, goType reflect.Type) {
		for goType.Kind() == reflect.Pointer {
			goType = goType.Elem()
		}
		if len(s.AllOf) == 1 {
			s = s.AllOf[0] // how OpenAPI 3.0 makes a reference nullable
		}
		if name := refName(s.Ref); contractTypes[name] != nil {
			if want := reflect.TypeOf(contractTypes[name]); want != goType {
				t.Errorf("%s refers to %s, but the server sends a %s", path, name, goType)
			}
			return // checked under its own name
		} else if name != "" {
			s = schemas[name]
		}
		if want, format := jsonType(goType); s.Type != want || format != "" && s.Format != format {
			t.Errorf("%s is %q (%q) in the contract, but the server sends %q (%q)", path, s.Type, s.Format, want, format)
			return
		}
		switch {
		case s.Type == "array" && s.Items == nil:
			t.Errorf("%s has no items in the contract", path)
		case s.Type == "array":
			compare(path+"[]", *s.Items, goType.Elem())
		case s.Type == "object" && goType.Kind() == reflect.Struct:
			compareFields(path, s, goType)
		}
	}

	for name, s := range schemas {
		if sent, ok := contractTypes[name]; ok {
			compareFields(name, s, reflect.TypeOf(sent))
		} else if !slices.Contains(uncheckedSchemas, name) {
			t.Errorf("add %s to contractTypes", name)
		}
	}
	for name := range contractTypes {
		if _, ok := schemas[name]; !ok {
			t.Errorf("%s is missing from the contract", name)
		}
	}
}

func refName(ref string) string { return strings.TrimPrefix(ref, "#/components/schemas/") }

// jsonFields maps the names encoding/json writes for a struct to their types.
func jsonFields(goType reflect.Type) map[string]reflect.Type {
	fields := map[string]reflect.Type{}
	for i := range goType.NumField() {
		field := goType.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		switch {
		case name == "-" || !field.IsExported() && !field.Anonymous:
		case field.Anonymous && name == "":
			for name, promoted := range jsonFields(field.Type) {
				fields[name] = promoted
			}
		case name == "":
			fields[field.Name] = field.Type
		default:
			fields[name] = field.Type
		}
	}
	return fields
}

// jsonType is the OpenAPI type and format of a Go type.
func jsonType(goType reflect.Type) (name, format string) {
	switch goType {
	case reflect.TypeFor[time.Time]():
		return "string", "date-time"
	case reflect.TypeFor[models.IPAddr]():
		return "string", ""
	case reflect.TypeFor[json.RawMessage]():
		return "object", ""
	}
	switch goType.Kind() {
	case reflect.String:
		return "string", ""
	case reflect.Bool:
		return "boolean", ""
	case reflect.Float32, reflect.Float64:
		return "number", ""
	case reflect.Slice, reflect.Array:
		return "array", ""
	case reflect.Struct, reflect.Map:
		return "object", ""
	}
	return "integer", ""
}
