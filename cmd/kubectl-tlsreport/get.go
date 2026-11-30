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

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/sebrandon1/go-toolbox/cliout"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	sigsyaml "sigs.k8s.io/yaml"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/export"
)

func newGetCmd() *cobra.Command {
	var watchFlag bool
	cmd := &cobra.Command{
		Use:   "get [name]",
		Short: "Display TLS compliance reports in a table",
		Example: `  # List all reports
  kubectl tlsreport get

  # Get reports as JSON
  kubectl tlsreport get -o json

  # Print only resource names, one per line
  kubectl tlsreport get -o name

  # Get reports with extra columns
  kubectl tlsreport get -o wide

  # Print table rows without the header
  kubectl tlsreport get --no-headers

  # Get a specific report
  kubectl tlsreport get my-service-443-abc12345

  # Get non-compliant endpoints in a namespace
  kubectl tlsreport get --status NonCompliant -n production

  # Watch reports as they are created or updated
  kubectl tlsreport get --watch`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGet(cmd, args, watchFlag)
		},
	}
	cmd.Flags().StringVarP(&outputFormat, "output", "o", "table", "Output format: "+supportedOutputFormats)
	cmd.Flags().BoolVar(&noHeaders, "no-headers", false, "Do not print column headers (table and wide output only)")
	cmd.Flags().BoolVarP(&watchFlag, "watch", "w", false, "Watch for create, update, and delete events")
	_ = cmd.RegisterFlagCompletionFunc("output", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{"table", "wide", "name", "json", "yaml"}, cobra.ShellCompDirectiveNoFileComp
	})

	return cmd
}

// validateGetFlags rejects flag combinations that would silently do nothing.
// It runs before any API call so a typo fails fast instead of after a list.
func validateGetFlags() error {
	if !noHeaders {
		return nil
	}
	switch outputFormat {
	case "table", "wide", "":
		return nil
	default:
		return fmt.Errorf("--no-headers is only valid with table or wide output")
	}
}

func runGet(cmd *cobra.Command, args []string, watchFlag bool) error {
	if err := validateGetFlags(); err != nil {
		return err
	}
	if watchFlag {
		return runGetWatch(cmd, args)
	}

	reports, err := fetchReports(cmd.Context())
	if err != nil {
		return err
	}

	if len(args) > 0 {
		name := args[0]
		for i := range reports {
			if reports[i].Name == name {
				matched := []securityv1alpha1.TLSComplianceReport{reports[i]}
				if err := outputReports(matched, cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
					return err
				}
				return checkExitCode(matched)
			}
		}
		return fmt.Errorf("report %q not found", name)
	}

	reports, err = export.FilterReports(reports, &filterOpts)
	if err != nil {
		return err
	}

	export.SortReports(reports, sortBy)

	if err := outputReports(reports, cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
		return err
	}
	return checkExitCode(reports)
}

func runGetWatch(cmd *cobra.Command, args []string) error {
	c, err := clientBuilder()
	if err != nil {
		return err
	}
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	return watchReports(cmd.Context(), c, name, cmd.OutOrStdout(), cmd.ErrOrStderr())
}

// watchMaxReconnectAttempts bounds how many times a watch that keeps closing
// without delivering events is re-established before the command gives up, so
// a permanently broken API server cannot spin forever.
const watchMaxReconnectAttempts = 5

// watchReconnectDelay is the pause before re-listing after an unexpected watch
// close. It is a variable so tests do not have to sleep.
var watchReconnectDelay = time.Second

// watchReports prints an initial snapshot, then streams changes. The API server
// closes un-timed watches periodically (resource-version expiry after 410 Gone,
// apiserver restart, proxy timeouts); a closed channel means "resume from a
// fresh list", not "the stream ended". Reconnecting keeps `--watch` running
// until the context is cancelled instead of exiting 0 as if it were done.
func watchReports(ctx context.Context, c client.WithWatch, name string, w, errW io.Writer) error {
	seen := make(map[string]securityv1alpha1.TLSComplianceReport)
	printed := false
	reconnects := 0

	for {
		reports, resourceVersion, err := listWatchReports(ctx, c, name)
		if err != nil {
			return err
		}

		if !printed {
			if err := writeWatchSnapshot(w, reports); err != nil {
				return err
			}
			printed = true
			for i := range reports {
				seen[reportKey(&reports[i])] = reports[i]
			}
		} else if err := writeWatchDelta(w, reports, seen); err != nil {
			return err
		}

		if ctx.Err() != nil {
			// Ctrl-C and other cancellations are a deliberate stop, not an error.
			return nil //nolint:nilerr // context cancellation must exit 0
		}

		watchOpts, err := reportListOptions(resourceVersion)
		if err != nil {
			return err
		}
		watcher, err := c.Watch(ctx, &securityv1alpha1.TLSComplianceReportList{}, watchOpts...)
		if err != nil {
			return fmt.Errorf("watching TLSComplianceReports: %w", err)
		}

		sawEvent, watchErr := consumeWatch(ctx, watcher, name, w, seen)
		watcher.Stop()
		if watchErr != nil {
			return watchErr
		}
		if ctx.Err() != nil {
			// Ctrl-C and other cancellations are a deliberate stop, not an error.
			return nil //nolint:nilerr // context cancellation must exit 0
		}

		if sawEvent {
			reconnects = 0
		}
		reconnects++
		if reconnects > watchMaxReconnectAttempts {
			return fmt.Errorf(
				"TLSComplianceReport watch closed %d times without a stable connection; giving up",
				watchMaxReconnectAttempts)
		}
		if errW != nil {
			fmt.Fprintf(errW, "warning: TLSComplianceReport watch closed; reconnecting (%d/%d)\n",
				reconnects, watchMaxReconnectAttempts)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(watchReconnectDelay):
		}
	}
}

// listWatchReports fetches the filtered, sorted reports and the list
// resourceVersion to resume watching from.
func listWatchReports(
	ctx context.Context,
	c client.WithWatch,
	name string,
) ([]securityv1alpha1.TLSComplianceReport, string, error) {
	listOpts, err := reportListOptions("")
	if err != nil {
		return nil, "", err
	}

	var reportList securityv1alpha1.TLSComplianceReportList
	if err := c.List(ctx, &reportList, listOpts...); err != nil {
		return nil, "", fmt.Errorf("listing TLSComplianceReports: %w", err)
	}

	reports := reportList.Items
	if name != "" {
		reports = filterReportsByName(reports, name)
	}
	reports, err = export.FilterReports(reports, &filterOpts)
	if err != nil {
		return nil, "", err
	}
	export.SortReports(reports, sortBy)
	return reports, reportList.ResourceVersion, nil
}

// consumeWatch forwards events to the writer and records them in seen. It
// returns true as soon as one event arrives, so a watch that delivers data and
// later closes is not counted as a failed reconnect.
func consumeWatch(
	ctx context.Context,
	watcher watch.Interface,
	name string,
	w io.Writer,
	seen map[string]securityv1alpha1.TLSComplianceReport,
) (bool, error) {
	sawEvent := false
	for {
		select {
		case <-ctx.Done():
			return sawEvent, nil
		case ev, ok := <-watcher.ResultChan():
			if !ok {
				return sawEvent, nil
			}
			sawEvent = true
			if err := handleGetWatchEvent(w, ev, name); err != nil {
				return sawEvent, err
			}
			recordWatchEvent(seen, ev, name)
		}
	}
}

// recordWatchEvent mirrors a watch event into the seen map used to suppress
// duplicate rows after a reconnect relist.
func recordWatchEvent(
	seen map[string]securityv1alpha1.TLSComplianceReport,
	ev watch.Event,
	name string,
) {
	report, ok := ev.Object.(*securityv1alpha1.TLSComplianceReport)
	if !ok || report == nil {
		return
	}
	if ev.Type == watch.Deleted {
		delete(seen, reportKey(report))
		return
	}
	if ev.Type != watch.Added && ev.Type != watch.Modified {
		return
	}
	if match, err := reportMatchesGetFilters(report, name); err != nil || !match {
		return
	}
	seen[reportKey(report)] = *report
}

// writeWatchDelta prints what changed while the watch was disconnected: new or
// modified reports, and reports that disappeared, without re-printing rows the
// caller has already seen.
func writeWatchDelta(
	w io.Writer,
	reports []securityv1alpha1.TLSComplianceReport,
	seen map[string]securityv1alpha1.TLSComplianceReport,
) error {
	current := make(map[string]struct{}, len(reports))
	for i := range reports {
		key := reportKey(&reports[i])
		current[key] = struct{}{}
		if prev, known := seen[key]; known && prev.ResourceVersion == reports[i].ResourceVersion {
			continue
		}
		if err := writeWatchEvent(w, &reports[i], false); err != nil {
			return err
		}
		seen[key] = reports[i]
	}

	missing := make([]string, 0, len(seen))
	for key := range seen {
		if _, ok := current[key]; !ok {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	for _, key := range missing {
		gone := seen[key]
		if err := writeWatchEvent(w, &gone, true); err != nil {
			return err
		}
		delete(seen, key)
	}
	return nil
}

func reportKey(report *securityv1alpha1.TLSComplianceReport) string {
	return report.Namespace + "/" + report.Name
}

func handleGetWatchEvent(w io.Writer, ev watch.Event, name string) error {
	switch ev.Type {
	case watch.Added, watch.Modified, watch.Deleted:
	case watch.Bookmark, watch.Error, "":
		if ev.Type == watch.Error {
			return fmt.Errorf("watch error: %v", ev.Object)
		}
		return nil
	default:
		return nil
	}

	report, ok := ev.Object.(*securityv1alpha1.TLSComplianceReport)
	if !ok || report == nil {
		return nil
	}

	deleted := ev.Type == watch.Deleted
	if !deleted {
		match, err := reportMatchesGetFilters(report, name)
		if err != nil {
			return err
		}
		if !match {
			return nil
		}
	} else if name != "" && report.Name != name {
		return nil
	}

	return writeWatchEvent(w, report, deleted)
}

func reportMatchesGetFilters(report *securityv1alpha1.TLSComplianceReport, name string) (bool, error) {
	if name != "" && report.Name != name {
		return false, nil
	}
	filtered, err := export.FilterReports([]securityv1alpha1.TLSComplianceReport{*report}, &filterOpts)
	if err != nil {
		return false, err
	}
	return len(filtered) > 0, nil
}

func filterReportsByName(reports []securityv1alpha1.TLSComplianceReport, name string) []securityv1alpha1.TLSComplianceReport {
	for i := range reports {
		if reports[i].Name == name {
			return []securityv1alpha1.TLSComplianceReport{reports[i]}
		}
	}
	return nil
}

func writeWatchSnapshot(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	switch outputFormat {
	case "json":
		for i := range reports {
			if err := writeWatchJSON(w, &reports[i]); err != nil {
				return err
			}
		}
		return nil
	case "yaml":
		for i := range reports {
			if err := writeWatchYAML(w, &reports[i], i > 0); err != nil {
				return err
			}
		}
		return nil
	case "name":
		return printNames(w, reports)
	case "wide":
		return writeWatchTable(w, reports, true)
	case "table", "":
		return writeWatchTable(w, reports, false)
	default:
		return fmt.Errorf("unknown output format: %s (supported: %s)", outputFormat, supportedOutputFormats)
	}
}

func writeWatchEvent(w io.Writer, report *securityv1alpha1.TLSComplianceReport, deleted bool) error {
	switch outputFormat {
	case "json":
		return writeWatchJSON(w, report)
	case "yaml":
		return writeWatchYAML(w, report, true)
	case "name":
		return writeReportName(w, report.Name)
	case "wide":
		_, err := fmt.Fprintln(w, formatReportTableRow(report, true, deleted))
		return err
	case "table", "":
		_, err := fmt.Fprintln(w, formatReportTableRow(report, false, deleted))
		return err
	default:
		return fmt.Errorf("unknown output format: %s (supported: %s)", outputFormat, supportedOutputFormats)
	}
}

func writeWatchJSON(w io.Writer, report *securityv1alpha1.TLSComplianceReport) error {
	return cliout.PrintJSONCompact(w, export.ToJSONReports([]securityv1alpha1.TLSComplianceReport{*report})[0])
}

func writeWatchYAML(w io.Writer, report *securityv1alpha1.TLSComplianceReport, separator bool) error {
	if separator {
		if _, err := fmt.Fprintln(w, "---"); err != nil {
			return err
		}
	}
	data, err := sigsyaml.Marshal(export.ToJSONReports([]securityv1alpha1.TLSComplianceReport{*report})[0])
	if err != nil {
		return fmt.Errorf("marshalling watch YAML: %w", err)
	}
	_, err = w.Write(data)
	return err
}

// writeWatchTable prints the initial watch snapshot. The header is emitted at
// most once per invocation — here, before streaming begins — so --no-headers is
// evaluated only on this path and never per event.
func writeWatchTable(w io.Writer, reports []securityv1alpha1.TLSComplianceReport, wide bool) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if !noHeaders {
		header := reportTableHeader
		if wide {
			header = reportTableWideHeader
		}
		if _, err := fmt.Fprintln(tw, header); err != nil {
			return err
		}
	}
	for i := range reports {
		if _, err := fmt.Fprintln(tw, formatReportTableRow(&reports[i], wide, false)); err != nil {
			return err
		}
	}
	return tw.Flush()
}

const reportTableHeader = "NAME\tHOST\tPORT\tSOURCE\tCOMPLIANCE\tGRADE\tKEYSTR\tFS\tTLS 1.3\tTLS 1.2\tPQC\tMLKEM\tNEXT SCAN"
const reportTableWideHeader = "NAME\tHOST\tPORT\tSOURCE\tNAMESPACE\tCOMPLIANCE\tGRADE\tKEYSTR\tFS\tTLS 1.3\tTLS 1.2\tTLS 1.0\tSSL 3.0\tPQC\tMLKEM\tTRUST\tISSUER\tCERT EXPIRY\tNEXT SCAN"

func outputReports(reports []securityv1alpha1.TLSComplianceReport, writers ...io.Writer) error {
	out := writerOrDefault(writers, 0, os.Stdout)
	errOut := writerOrDefault(writers, 1, os.Stderr)
	if len(reports) == 0 {
		if err := printNoMatchingReports(errOut); err != nil {
			return err
		}
		switch outputFormat {
		case "json":
			return export.WriteJSON(out, reports)
		case "yaml":
			return export.WriteYAML(out, reports)
		case "wide", "table", "name", "":
			return nil
		default:
			return fmt.Errorf("unknown output format: %s (supported: %s)", outputFormat, supportedOutputFormats)
		}
	}

	switch outputFormat {
	case "json":
		return export.WriteJSON(out, reports)
	case "yaml":
		return export.WriteYAML(out, reports)
	case "name":
		return printNames(out, reports)
	case "wide":
		return printReportTableWide(reports, out, errOut)
	case "table", "":
		return printReportTable(reports, out, errOut)
	default:
		return fmt.Errorf("unknown output format: %s (supported: %s)", outputFormat, supportedOutputFormats)
	}
}

// supportedOutputFormats is the `-o` value list quoted in every unknown-format
// error, so the help text and the errors cannot drift apart.
const supportedOutputFormats = "table, wide, name, json, yaml"

// reportResourceName is the kubectl name prefix for a TLSComplianceReport,
// matching what `kubectl get -o name` prints for the CRD.
const reportResourceName = "tlscompliancereport"

// printNames writes one resource identifier per line, in the same shape as
// `kubectl get -o name`, so shell pipelines can consume report names directly.
func printNames(w io.Writer, reports []securityv1alpha1.TLSComplianceReport) error {
	for i := range reports {
		if err := writeReportName(w, reports[i].Name); err != nil {
			return err
		}
	}
	return nil
}

func writeReportName(w io.Writer, name string) error {
	_, err := fmt.Fprintf(w, "%s/%s\n", reportResourceName, name)
	return err
}

func printReportTable(reports []securityv1alpha1.TLSComplianceReport, writers ...io.Writer) error {
	if len(reports) == 0 {
		return printNoMatchingReports(writerOrDefault(writers, 1, os.Stderr))
	}
	w := tabwriter.NewWriter(writerOrDefault(writers, 0, os.Stdout), 0, 4, 2, ' ', 0)
	if !noHeaders {
		if _, err := fmt.Fprintln(w, reportTableHeader); err != nil {
			return err
		}
	}
	for i := range reports {
		if _, err := fmt.Fprintln(w, formatReportTableRow(&reports[i], false, false)); err != nil {
			return err
		}
	}
	return w.Flush()
}

func printReportTableWide(reports []securityv1alpha1.TLSComplianceReport, writers ...io.Writer) error {
	if len(reports) == 0 {
		return printNoMatchingReports(writerOrDefault(writers, 1, os.Stderr))
	}
	w := tabwriter.NewWriter(writerOrDefault(writers, 0, os.Stdout), 0, 4, 2, ' ', 0)
	if !noHeaders {
		if _, err := fmt.Fprintln(w, reportTableWideHeader); err != nil {
			return err
		}
	}
	for i := range reports {
		if _, err := fmt.Fprintln(w, formatReportTableRow(&reports[i], true, false)); err != nil {
			return err
		}
	}
	return w.Flush()
}

func formatReportTableRow(r *securityv1alpha1.TLSComplianceReport, wide, deleted bool) string {
	compliance := string(r.Status.ComplianceStatus)
	if deleted {
		compliance = "Deleted"
	}
	if !wide {
		return fmt.Sprintf("%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s",
			r.Name,
			r.Spec.Host,
			r.Spec.Port,
			string(r.Spec.SourceKind),
			compliance,
			r.Status.OverallCipherGrade,
			stringDash(r.Status.OverallKeyStrength),
			boolDash(r.Status.ForwardSecrecy),
			boolDash(r.Status.TLSVersions.TLS13),
			boolDash(r.Status.TLSVersions.TLS12),
			string(r.Status.PQCReadiness),
			boolDash(r.Status.MLKEMSupported),
			formatNextScanAt(r.Status.NextScanAt, time.Now()),
		)
	}

	issuer := "-"
	expiry := "-"
	trust := "-"
	if r.Status.CertificateInfo != nil {
		if r.Status.CertificateInfo.Issuer != "" {
			issuer = r.Status.CertificateInfo.Issuer
		}
		if r.Status.CertificateInfo.NotAfter != nil {
			expiry = r.Status.CertificateInfo.NotAfter.Format("2006-01-02")
		}
		if r.Status.CertificateInfo.Trusted != nil {
			trust = strconv.FormatBool(*r.Status.CertificateInfo.Trusted)
		}
	}
	return fmt.Sprintf("%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s",
		r.Name,
		r.Spec.Host,
		r.Spec.Port,
		string(r.Spec.SourceKind),
		r.Spec.SourceNamespace,
		compliance,
		r.Status.OverallCipherGrade,
		stringDash(r.Status.OverallKeyStrength),
		boolDash(r.Status.ForwardSecrecy),
		boolDash(r.Status.TLSVersions.TLS13),
		boolDash(r.Status.TLSVersions.TLS12),
		boolDash(r.Status.TLSVersions.TLS10),
		boolDash(r.Status.TLSVersions.SSL30),
		string(r.Status.PQCReadiness),
		boolDash(r.Status.MLKEMSupported),
		trust,
		issuer,
		expiry,
		formatNextScanAt(r.Status.NextScanAt, time.Now()),
	)
}

func formatNextScanAt(next *metav1.Time, now time.Time) string {
	if next == nil {
		return "-"
	}
	remaining := next.Sub(now)
	if remaining <= 0 {
		return "now"
	}
	return "in " + formatAge(remaining)
}

func boolDash(b bool) string {
	if b {
		return "true"
	}
	return "-"
}

func stringDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func reportListOptions(resourceVersion string) ([]client.ListOption, error) {
	var opts []client.ListOption
	if labelSelector != "" {
		sel, err := labels.Parse(labelSelector)
		if err != nil {
			return nil, fmt.Errorf("parsing label selector: %w", err)
		}
		opts = append(opts, client.MatchingLabelsSelector{Selector: sel})
	}
	if resourceVersion != "" {
		opts = append(opts, &client.ListOptions{
			Raw: &metav1.ListOptions{ResourceVersion: resourceVersion},
		})
	}
	return opts, nil
}
