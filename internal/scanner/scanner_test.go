package scanner

import (
	"reflect"
	"strings"
	"testing"
)

// Guarantees the auditor can never call a mutating AWS API.
func TestClientInterfacesAreReadOnly(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf((*EC2API)(nil)).Elem(),
		reflect.TypeOf((*S3API)(nil)).Elem(),
	} {
		if typ.NumMethod() == 0 {
			t.Fatalf("%s has no methods", typ.Name())
		}
		for i := 0; i < typ.NumMethod(); i++ {
			n := typ.Method(i).Name
			if !strings.HasPrefix(n, "Describe") && !strings.HasPrefix(n, "List") && !strings.HasPrefix(n, "Get") {
				t.Errorf("%s.%s is not a read-only method", typ.Name(), n)
			}
		}
	}
}
