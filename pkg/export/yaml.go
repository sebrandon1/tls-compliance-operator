/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package export

import (
	"fmt"
	"io"

	sigsyaml "sigs.k8s.io/yaml"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
)

// WriteYAML writes TLSComplianceReport items as YAML to the given writer,
// using the same camelCase keys as WriteJSON.
func WriteYAML(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	return writeYAML(w, ToJSONReports(reports), "YAML")
}

// WriteRawYAML writes the full TLSComplianceReport objects as YAML.
func WriteRawYAML(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	return writeYAML(w, withReportTypeMeta(reports), "raw YAML")
}

// writeYAML marshals v with sigs.k8s.io/yaml, which honors json tags.
func writeYAML(w io.Writer, v any, kind string) error {
	data, err := sigsyaml.Marshal(v)
	if err != nil {
		return fmt.Errorf("encoding %s: %w", kind, err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("writing %s: %w", kind, err)
	}
	return nil
}
