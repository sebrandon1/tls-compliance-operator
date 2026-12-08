//go:build e2e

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

package e2e

import "testing"

// These cover the shape helpers only, so they run without a cluster:
//   go test -tags=e2e ./test/e2e/ -run 'TestMarkdown|TestHTMLTable'

func TestMarkdownCells(t *testing.T) {
	tests := []struct {
		name string
		line string
		want []string
	}{
		{
			name: "header",
			line: "| Host | Port | PQC Policy |",
			want: []string{"Host", "Port", "PQC Policy"},
		},
		{
			name: "values and padding are trimmed",
			line: "|  svc.default |  443 | Transitional |",
			want: []string{"svc.default", "443", "Transitional"},
		},
		{
			name: "empty cell is kept so columns still line up",
			line: "| svc.default | 443 |  | true |",
			want: []string{"svc.default", "443", "", "true"},
		},
		{
			name: "heading ends the table",
			line: "### PQC Policy details",
			want: []string{"### PQC Policy details"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := markdownCells(tc.line)
			if len(got) != len(tc.want) {
				t.Fatalf("markdownCells(%q) = %v, want %v", tc.line, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("cell %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestMarkdownColumn(t *testing.T) {
	header := markdownCells("| Host | Port | PQC Policy | MLKEM |")
	for name, want := range map[string]int{"Host": 0, "Port": 1, "PQC Policy": 2, "MLKEM": 3} {
		if got := markdownColumn(header, name); got != want {
			t.Errorf("markdownColumn(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestHTMLTableShape(t *testing.T) {
	page := `<html><body>
<table>
<thead><tr>
<th>Host</th><th>Port</th><th>PQC Policy</th><th>Age</th>
</tr></thead>
<tbody>

<tr>
<td>svc.default</td><td>443</td>
<td><span class="pill warn">Transitional</span></td><td>5m</td>
</tr>

<tr>
<td>other.default</td><td>8443</td>
<td></td><td>9m</td>
</tr>

</tbody>
</table>
</body></html>`

	headerCells, rowCells := htmlTableShape(page)
	if headerCells != 4 {
		t.Errorf("headerCells = %d, want 4", headerCells)
	}
	if len(rowCells) != 2 {
		t.Fatalf("got %d body rows, want 2", len(rowCells))
	}
	for i, cells := range rowCells {
		if cells != headerCells {
			t.Errorf("row %d has %d cells, header has %d", i, cells, headerCells)
		}
	}
}

func TestHTMLTableShape_MissingTable(t *testing.T) {
	headerCells, rowCells := htmlTableShape("<html><body>no table</body></html>")
	if headerCells != 0 || len(rowCells) != 0 {
		t.Errorf("got headerCells=%d rowCells=%v for a page without a table", headerCells, rowCells)
	}
}
