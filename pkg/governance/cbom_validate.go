package governance

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed schemas/*.json
var embeddedSchemas embed.FS

var (
	schemaOnce     sync.Once
	resolvedSchema *jsonschema.Resolved
	schemaInitErr  error
)

func getCycloneDX17Schema() (*jsonschema.Resolved, error) {
	schemaOnce.Do(func() {
		raw, err := embeddedSchemas.ReadFile("schemas/bom-1.7.schema.json")
		if err != nil {
			schemaInitErr = fmt.Errorf("read embedded bom-1.7.schema.json: %w", err)
			return
		}
		var root jsonschema.Schema
		if err := json.Unmarshal(raw, &root); err != nil {
			schemaInitErr = fmt.Errorf("unmarshal bom-1.7.schema.json: %w", err)
			return
		}
		loader := func(uri *url.URL) (*jsonschema.Schema, error) {
			name := path.Base(uri.Path)
			data, err := embeddedSchemas.ReadFile("schemas/" + name)
			if err != nil {
				return nil, fmt.Errorf("load embedded schema %q (%s): %w", name, uri.String(), err)
			}
			var s jsonschema.Schema
			if err := json.Unmarshal(data, &s); err != nil {
				return nil, fmt.Errorf("unmarshal embedded schema %q: %w", name, err)
			}
			return &s, nil
		}
		resolvedSchema, schemaInitErr = root.Resolve(&jsonschema.ResolveOptions{
			BaseURI: "http://cyclonedx.org/schema/bom-1.7.schema.json",
			Loader:  loader,
		})
		if schemaInitErr != nil {
			schemaInitErr = fmt.Errorf("resolve CycloneDX 1.7 schema: %w", schemaInitErr)
		}
	})
	return resolvedSchema, schemaInitErr
}

// ValidateCycloneDX17JSON validates a CycloneDX 1.7 JSON CBOM document against
// the vendored official CycloneDX 1.7 JSON schemas and enforces semantic
// invariants (no deprecated CycloneDX 1.6 keys and no dangling bom-ref edges).
func ValidateCycloneDX17JSON(data []byte) error {
	schema, err := getCycloneDX17Schema()
	if err != nil {
		return err
	}

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("unmarshal CBOM JSON: %w", err)
	}

	var errs []error
	if err := schema.Validate(doc); err != nil {
		errs = append(errs, fmt.Errorf("CycloneDX 1.7 schema validation failed: %w", err))
	}

	if err := validateDeprecatedKeys("$", doc); err != nil {
		errs = append(errs, err)
	}
	if err := validateBOMRefIntegrity(doc); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

var deprecatedCDX16Keys = map[string]bool{
	"curve":                 true,
	"signatureAlgorithmRef": true,
	"subjectPublicKeyRef":   true,
	"cryptoRefArray":        true,
	"certificateExtension":  true,
	"algorithmRef":          true,
}

func validateDeprecatedKeys(nodePath string, node any) error {
	var errs []error
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			childPath := nodePath + "." + k
			if deprecatedCDX16Keys[k] {
				errs = append(errs, fmt.Errorf("deprecated CycloneDX 1.6 key %q at %s", k, childPath))
			}
			if err := validateDeprecatedKeys(childPath, child); err != nil {
				errs = append(errs, err)
			}
		}
	case []any:
		for _, elem := range v {
			if err := validateDeprecatedKeys(nodePath+"[]", elem); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func validateBOMRefIntegrity(doc map[string]any) error {
	declaredRefs := make(map[string]bool)
	if comps, ok := doc["components"].([]any); ok {
		for _, raw := range comps {
			c, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if ref, ok := c["bom-ref"].(string); ok && ref != "" {
				declaredRefs[ref] = true
			}
		}
	}

	var errs []error
	if comps, ok := doc["components"].([]any); ok {
		for _, raw := range comps {
			c, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			compRef, _ := c["bom-ref"].(string)
			cp, ok := c["cryptoProperties"].(map[string]any)
			if !ok {
				continue
			}

			if pp, ok := cp["protocolProperties"].(map[string]any); ok {
				if suites, ok := pp["cipherSuites"].([]any); ok {
					for _, rawSuite := range suites {
						suite, ok := rawSuite.(map[string]any)
						if !ok {
							continue
						}
						suiteName, _ := suite["name"].(string)
						if algs, ok := suite["algorithms"].([]any); ok {
							for _, rawAlg := range algs {
								algRef, _ := rawAlg.(string)
								if algRef != "" && !declaredRefs[algRef] {
									errs = append(errs, fmt.Errorf("component %q cipherSuite %q references undeclared algorithm bom-ref %q", compRef, suiteName, algRef))
								}
							}
						}
					}
				}
				checkRelatedAssets(compRef, "protocolProperties", pp, declaredRefs, &errs)
			}
			if certP, ok := cp["certificateProperties"].(map[string]any); ok {
				checkRelatedAssets(compRef, "certificateProperties", certP, declaredRefs, &errs)
			}
			if rcmP, ok := cp["relatedCryptoMaterialProperties"].(map[string]any); ok {
				checkRelatedAssets(compRef, "relatedCryptoMaterialProperties", rcmP, declaredRefs, &errs)
			}
			if algP, ok := cp["algorithmProperties"].(map[string]any); ok {
				checkRelatedAssets(compRef, "algorithmProperties", algP, declaredRefs, &errs)
			}
		}
	}

	if deps, ok := doc["dependencies"].([]any); ok {
		for _, rawDep := range deps {
			dep, ok := rawDep.(map[string]any)
			if !ok {
				continue
			}
			ref, _ := dep["ref"].(string)
			if ref != "" && !declaredRefs[ref] {
				errs = append(errs, fmt.Errorf("dependency ref %q is not declared in components[]", ref))
			}
			if dependsOn, ok := dep["dependsOn"].([]any); ok {
				for _, rawChild := range dependsOn {
					child, _ := rawChild.(string)
					if child != "" && !declaredRefs[child] {
						errs = append(errs, fmt.Errorf("dependency %q dependsOn undeclared bom-ref %q", ref, child))
					}
				}
			}
			if provides, ok := dep["provides"].([]any); ok {
				for _, rawProv := range provides {
					prov, _ := rawProv.(string)
					if prov != "" && !declaredRefs[prov] {
						errs = append(errs, fmt.Errorf("dependency %q provides undeclared bom-ref %q", ref, prov))
					}
				}
			}
		}
	}

	return errors.Join(errs...)
}

func checkRelatedAssets(compRef, section string, props map[string]any, declaredRefs map[string]bool, errs *[]error) {
	assets, ok := props["relatedCryptographicAssets"].([]any)
	if !ok {
		return
	}
	for _, rawAsset := range assets {
		asset, ok := rawAsset.(map[string]any)
		if !ok {
			continue
		}
		ref, _ := asset["ref"].(string)
		if ref != "" && !declaredRefs[ref] {
			*errs = append(*errs, fmt.Errorf("component %q %s.relatedCryptographicAssets references undeclared bom-ref %q", compRef, section, ref))
		}
	}
}
