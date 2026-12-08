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
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/sebrandon1/go-toolbox/cobrautil"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	securityv1alpha1 "github.com/sebrandon1/tls-compliance-operator/api/v1alpha1"
	"github.com/sebrandon1/tls-compliance-operator/pkg/export"
	"github.com/sebrandon1/tls-compliance-operator/pkg/pqcpolicy"
)

var scheme = runtime.NewScheme()

// outputWriter preserves the first output error while allowing formatted
// output helpers to keep their existing sequential structure.
type outputWriter struct {
	w   io.Writer
	err error
}

func (w *outputWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	written, err := w.w.Write(p)
	w.err = err
	return written, err
}

func (w *outputWriter) Fprintf(format string, args ...any) {
	if w.err != nil {
		return
	}
	_, w.err = fmt.Fprintf(w.w, format, args...)
}

func (w *outputWriter) Err() error {
	return w.err
}

func writerOrDefault(writers []io.Writer, index int, fallback io.Writer) io.Writer {
	if index < len(writers) && writers[index] != nil {
		return writers[index]
	}
	return fallback
}

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(securityv1alpha1.AddToScheme(scheme))
}

var version = "dev"

var (
	filterOpts          export.FilterOptions
	sortBy              string
	kubeconfig          string
	kubecontext         string
	labelSelector       string
	outputFormat        string
	noHeaders           bool
	targetOutputFormat  string
	failOnNonCompliant  bool
	requirePQC          bool
	requirePQCPolicy    bool
	allowTransitional   bool
	expectedGroups      string
	groupsMode          string
	failOnGroupMismatch bool
	rawExport           bool
	clientBuilder       = buildClient
)

type exitCodeError struct {
	code int
}

func (e exitCodeError) Error() string {
	return fmt.Sprintf("exit code %d", e.code)
}

func checkExitCode(reports []securityv1alpha1.TLSComplianceReport) error {
	if failOnNonCompliant && export.HasNonCompliantReports(reports) {
		return exitCodeError{code: 1}
	}
	if requirePQC {
		result := export.EvaluatePQCGate(reports)
		if !result.Passed() {
			return exitCodeError{code: 1}
		}
	}
	if requirePQCPolicy {
		result := export.EvaluatePQCPolicyGate(reports)
		if !result.Passed(allowTransitional) {
			return exitCodeError{code: 1}
		}
	}

	if failOnGroupMismatch {
		result, err := evaluateGroupsGate(reports)
		if err != nil {
			return err
		}
		if !result.Passed() {
			return exitCodeError{code: 1}
		}
	}
	return nil
}

// parseExpectedGroups splits the --expected-groups flag into group names.
func parseExpectedGroups() ([]string, error) {
	if strings.TrimSpace(expectedGroups) == "" {
		return nil, fmt.Errorf("--fail-on-group-mismatch requires --expected-groups")
	}
	groups := export.SplitGroups(expectedGroups)
	if len(groups) == 0 {
		return nil, fmt.Errorf("--expected-groups contains no group names")
	}
	return groups, nil
}

func main() {
	if err := cobrautil.Execute(newRootCmd()); err != nil {
		var ece exitCodeError
		if errors.As(err, &ece) {
			os.Exit(ece.code)
		}
		// Best-effort reporting after Execute has already failed; stderr failure
		// cannot turn this command into a successful exit.
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "kubectl-tlsreport [csv|json|yaml|junit|markdown|md|html|sarif]",
		Short: "Export TLS compliance reports from the cluster",
		Long: `Export TLS compliance reports from the cluster in various formats.

Supported formats: csv (default), json, yaml, junit, markdown (or md), html, sarif

Use --kubeconfig and --context to target a specific cluster.`,
		Args:          cobra.MaximumNArgs(1),
		RunE:          runExport,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cobrautil.SetVersion(rootCmd, version)

	rootCmd.PersistentFlags().StringVarP(&filterOpts.Namespace, "namespace", "n", "", "Filter by source namespace")
	rootCmd.PersistentFlags().StringVar(&filterOpts.Status, "status", "", "Filter by compliance status (e.g. Compliant, NonCompliant)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.Source, "source", "", "Filter by source kind (e.g. Service, Ingress, Route, Pod)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.PQCPolicyStatus, "pqc-policy-status", "", "Filter by PQC policy status (Compliant, Transitional, NonCompliant)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.PQCStatus, "pqc-status", "", "Filter by PQC readiness (PQCFull, PQCReady, TLS13Capable, LegacyTLS, NoPQC)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.ExpiresWithin, "expires-within", "", "Show certs expiring within duration (e.g. 30d, 7d, 90d)")
	rootCmd.PersistentFlags().BoolVar(&filterOpts.Expired, "expired", false, "Show only expired certificates")
	rootCmd.PersistentFlags().StringVar(&filterOpts.Issuer, "cert-issuer", "", "Filter by certificate issuer (substring match)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.Subject, "cert-subject", "", "Filter by certificate subject (substring match)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.TLSVersion, "tls-version", "", "Filter by TLS version support (1.0, 1.1, 1.2, 1.3, ssl3.0)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.Grade, "grade", "", "Filter by exact cipher grade (A, B, C, D, F)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.MinGrade, "min-grade", "", "Filter by minimum cipher grade (e.g. B shows A and B)")
	rootCmd.PersistentFlags().StringVar(&filterOpts.Trust, "trust", "", "Filter by certificate chain trust (trusted, untrusted, unknown)")
	rootCmd.PersistentFlags().StringVar(&sortBy, "sort-by", "", "Sort results by field (host, port, compliance, expiry, grade, pqc, pqc-policy)")
	rootCmd.PersistentFlags().StringVar(&kubeconfig, "kubeconfig", "", "Path to the kubeconfig file to use")
	rootCmd.PersistentFlags().StringVar(&kubecontext, "context", "", "The kubeconfig context to use")
	rootCmd.PersistentFlags().StringVarP(&labelSelector, "selector", "l", "", "Label selector to filter reports (e.g. host-network=true)")
	rootCmd.PersistentFlags().BoolVar(&failOnNonCompliant, "fail-on-non-compliant", false,
		"Exit with code 1 if any non-compliant endpoints are found (NonCompliant, NoTLS, PlaintextHTTP)")
	rootCmd.PersistentFlags().BoolVar(&requirePQC, "require-pqc", false,
		"Exit with code 1 unless every scannable endpoint is PQCReady or PQCFull (TLS 1.3 with ML-KEM); unscannable endpoints are skipped")
	rootCmd.PersistentFlags().BoolVar(&requirePQCPolicy, "require-pqc-policy", false,
		"Exit with code 1 when any scannable endpoint's status.pqcPolicy is NonCompliant; unscannable endpoints are skipped")
	rootCmd.PersistentFlags().BoolVar(&allowTransitional, "allow-transitional", true,
		"With --require-pqc-policy, treat Transitional endpoints as passing; set false to fail on them too")
	rootCmd.PersistentFlags().StringVar(&expectedGroups, "expected-groups", "",
		"Comma-separated TLS groups the endpoints must advertise (e.g. X25519MLKEM768,X25519)")
	rootCmd.PersistentFlags().StringVar(&groupsMode, "expected-groups-mode", "contains",
		"How --expected-groups is compared: contains (subset) or exact (set equality)")
	rootCmd.PersistentFlags().BoolVar(&failOnGroupMismatch, "fail-on-group-mismatch", false,
		"Exit with code 1 when the advertised groups do not satisfy --expected-groups")
	rootCmd.Flags().BoolVar(&rawExport, "raw", false, "Export full TLSComplianceReport objects instead of the flattened schema (json and yaml only)")

	rootCmd.AddCommand(newSummaryCmd())
	rootCmd.AddCommand(newGetCmd())
	rootCmd.AddCommand(newDescribeCmd())
	rootCmd.AddCommand(newDiffCmd())
	rootCmd.AddCommand(newRescanCmd())
	rootCmd.AddCommand(newTargetCmd())
	rootCmd.AddCommand(newDoctorCmd())
	rootCmd.AddCommand(newVersionCmd())
	rootCmd.AddCommand(cobrautil.NewCompletionCommand(rootCmd, "kubectl-tlsreport"))

	registerFlagCompletions(rootCmd)

	return rootCmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the plugin version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "kubectl-tlsreport "+version)
			return err
		},
	}
}

func printNoMatchingReports(writers ...io.Writer) error {
	_, err := fmt.Fprintln(writerOrDefault(writers, 0, os.Stderr), "No reports match the specified filters.")
	return err
}

func printNoMatchingTargets(writers ...io.Writer) error {
	_, err := fmt.Fprintln(writerOrDefault(writers, 0, os.Stderr), "No targets match the specified filters.")
	return err
}

// sortByValues lists the accepted --sort-by keys, for shell completion.
var sortByValues = []string{"host", "port", "compliance", "expiry", "grade", "pqc", "pqc-policy"}

// pqcPolicyStatusValues lists the accepted --pqc-policy-status values, for
// shell completion.
var pqcPolicyStatusValues = func() []string {
	statuses := make([]string, 0, len(pqcpolicy.Statuses))
	for _, status := range pqcpolicy.Statuses {
		statuses = append(statuses, string(status))
	}
	return statuses
}()

func registerFlagCompletions(rootCmd *cobra.Command) {
	_ = rootCmd.RegisterFlagCompletionFunc("status", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			string(securityv1alpha1.ComplianceStatusCompliant),
			string(securityv1alpha1.ComplianceStatusNonCompliant),
			string(securityv1alpha1.ComplianceStatusWarning),
			string(securityv1alpha1.ComplianceStatusUnreachable),
			string(securityv1alpha1.ComplianceStatusTimeout),
			string(securityv1alpha1.ComplianceStatusClosed),
			string(securityv1alpha1.ComplianceStatusFiltered),
			string(securityv1alpha1.ComplianceStatusLocalhostOnly),
			string(securityv1alpha1.ComplianceStatusNoTLS),
			string(securityv1alpha1.ComplianceStatusPlaintextHTTP),
			string(securityv1alpha1.ComplianceStatusMutualTLSRequired),
			string(securityv1alpha1.ComplianceStatusPending),
			string(securityv1alpha1.ComplianceStatusUnknown),
		}, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("source", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			string(securityv1alpha1.SourceKindService),
			string(securityv1alpha1.SourceKindIngress),
			string(securityv1alpha1.SourceKindRoute),
			string(securityv1alpha1.SourceKindTarget),
			string(securityv1alpha1.SourceKindPod),
			string(securityv1alpha1.SourceKindHTTPRoute),
			string(securityv1alpha1.SourceKindTLSRoute),
			string(securityv1alpha1.SourceKindGRPCRoute),
			string(securityv1alpha1.SourceKindGateway),
		}, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("pqc-status", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		levels := make([]string, 0, len(securityv1alpha1.PQCReadinessLevels))
		for _, level := range securityv1alpha1.PQCReadinessLevels {
			levels = append(levels, string(level))
		}
		return levels, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("pqc-policy-status", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return pqcPolicyStatusValues, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("sort-by", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return sortByValues, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("tls-version", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{"1.0", "1.1", "1.2", "1.3", "ssl3.0"}, cobra.ShellCompDirectiveNoFileComp
	})
	_ = rootCmd.RegisterFlagCompletionFunc("trust", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{"trusted", "untrusted", "unknown"}, cobra.ShellCompDirectiveNoFileComp
	})
}

func printConditions(w io.Writer, conditions []metav1.Condition) error {
	if len(conditions) == 0 {
		return nil
	}
	if _, err := fmt.Fprintf(w, "\nConditions:\n"); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "  TYPE\tSTATUS\tREASON\tMESSAGE"); err != nil {
		return err
	}
	for _, c := range conditions {
		if _, err := fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", c.Type, c.Status, c.Reason, c.Message); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func buildClient() (client.WithWatch, error) {
	restConfig, err := buildRestConfig()
	if err != nil {
		return nil, err
	}

	c, err := client.NewWithWatch(restConfig, client.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("creating client: %w", err)
	}
	return c, nil
}

// buildRestConfig resolves --kubeconfig/--context into a REST config.
func buildRestConfig() (*rest.Config, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		loadingRules.ExplicitPath = kubeconfig
	}
	configOverrides := &clientcmd.ConfigOverrides{}
	if kubecontext != "" {
		configOverrides.CurrentContext = kubecontext
	}
	kubeConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, configOverrides)

	restConfig, err := kubeConfig.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("building kubeconfig: %w", err)
	}
	return restConfig, nil
}

// buildDoctorClients builds the discovery, typed, and controller-runtime
// clients the doctor checks use. All are read-only.
func buildDoctorClients() (doctorClients, error) {
	restConfig, err := buildRestConfig()
	if err != nil {
		return doctorClients{}, err
	}
	disco, err := discovery.NewDiscoveryClientForConfig(restConfig)
	if err != nil {
		return doctorClients{}, fmt.Errorf("creating discovery client: %w", err)
	}
	kube, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return doctorClients{}, fmt.Errorf("creating Kubernetes client: %w", err)
	}
	c, err := client.NewWithWatch(restConfig, client.Options{Scheme: scheme})
	if err != nil {
		return doctorClients{}, fmt.Errorf("creating client: %w", err)
	}
	return doctorClients{discovery: disco, kube: kube, reader: c}, nil
}

func fetchReports(ctx context.Context) ([]securityv1alpha1.TLSComplianceReport, error) {
	c, err := clientBuilder()
	if err != nil {
		return nil, err
	}
	return fetchReportsWithClient(ctx, c)
}

func fetchReportsWithClient(ctx context.Context, c client.Client) ([]securityv1alpha1.TLSComplianceReport, error) {
	listOpts, err := reportListOptions("")
	if err != nil {
		return nil, err
	}

	var reportList securityv1alpha1.TLSComplianceReportList
	if err := c.List(ctx, &reportList, listOpts...); err != nil {
		return nil, fmt.Errorf("listing TLSComplianceReports: %w", err)
	}

	return reportList.Items, nil
}
