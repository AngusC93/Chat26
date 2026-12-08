package config

import (
	"reflect"
	"strings"
	"sync"
)

// Schema returns a JSON Schema (2020-12) describing Runtime, for the admin UI
// to build its forms from and for API clients. Beyond standard keywords it uses:
//
//	title, description   from the label and help struct tags
//	x-order              property names in declaration order
//	x-reload: "restart"  the field applies only after a restart
//	x-secret: true       a Secret (see the Secret type for its API forms)
//	x-unit               e.g. "bytes", "per second"
//	format               "duration" (Go syntax such as "90s"), "multiline"
var Schema = sync.OnceValue(func() map[string]any {
	s := schemaFor(reflect.TypeFor[Runtime](), "")
	s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	s["title"] = "Chat26 runtime configuration"
	return s
})

var durationType = reflect.TypeFor[Duration]()

func schemaFor(t reflect.Type, tag reflect.StructTag) map[string]any {
	s := map[string]any{}
	if v := tag.Get("label"); v != "" {
		s["title"] = v
	}
	if v := tag.Get("help"); v != "" {
		s["description"] = v
	}
	if tag.Get("reload") == "restart" {
		s["x-reload"] = "restart"
	}
	if v := tag.Get("unit"); v != "" {
		s["x-unit"] = v
	}
	if v := tag.Get("format"); v != "" {
		s["format"] = v
	}
	switch {
	case t == durationType:
		s["type"] = "string"
		s["format"] = "duration"
		s["pattern"] = `^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	case t == secretType:
		s["type"] = "object"
		s["x-secret"] = true
		s["properties"] = map[string]any{
			"set":   map[string]any{"type": "boolean"},
			"plain": map[string]any{"type": "string", "writeOnly": true},
			"clear": map[string]any{"type": "boolean", "writeOnly": true},
		}
		s["additionalProperties"] = false
	case t.Kind() == reflect.String:
		s["type"] = "string"
		if v := tag.Get("enum"); v != "" {
			s["enum"] = strings.Split(v, ",")
		}
	case t.Kind() == reflect.Bool:
		s["type"] = "boolean"
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Uint64:
		s["type"] = "integer"
		s["minimum"] = 0
	case t.Kind() == reflect.Float32 || t.Kind() == reflect.Float64:
		s["type"] = "number"
		s["minimum"] = 0
	case t.Kind() == reflect.Slice:
		s["type"] = []string{"array", "null"}
		s["items"] = schemaFor(t.Elem(), "")
	case t.Kind() == reflect.Map:
		s["type"] = []string{"object", "null"}
		s["additionalProperties"] = schemaFor(t.Elem(), "")
	case t.Kind() == reflect.Struct:
		props := map[string]any{}
		var order []string
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			props[name] = schemaFor(f.Type, f.Tag)
			order = append(order, name)
		}
		s["type"] = "object"
		s["properties"] = props
		s["x-order"] = order
		s["additionalProperties"] = false
	}
	return s
}
