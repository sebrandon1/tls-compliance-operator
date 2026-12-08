{{/*
Helpers for tls-compliance-operator. Names follow the kustomize output:
<fullname>-controller-manager, <fullname>-manager-role, and so on.
*/}}

{{- define "tco.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "tco.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.managerName" -}}
{{- printf "%s-controller-manager" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "tco.managerName" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Every derived object name is truncated to 63 characters after its suffix is
appended, so a long release name cannot push a name past the Kubernetes limit.
The metrics service name is the longest chain, and helm lint (which renders
with the release name "test-release") enforces the limit.
*/}}
{{- define "tco.metricsServiceName" -}}
{{- printf "%s-metrics-service" (include "tco.managerName" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.managerRoleName" -}}
{{- printf "%s-manager-role" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.managerRoleBindingName" -}}
{{- printf "%s-manager-rolebinding" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.leaderElectionRoleName" -}}
{{- printf "%s-leader-election-role" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.leaderElectionRoleBindingName" -}}
{{- printf "%s-leader-election-rolebinding" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.metricsAuthRoleName" -}}
{{- printf "%s-metrics-auth-role" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.metricsAuthRoleBindingName" -}}
{{- printf "%s-metrics-auth-rolebinding" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.metricsReaderName" -}}
{{- printf "%s-metrics-reader" (include "tco.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tco.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "tco.labels" -}}
helm.sh/chart: {{ include "tco.chart" . }}
{{ include "tco.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "tco.selectorLabels" -}}
app.kubernetes.io/name: {{ include "tco.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
control-plane: controller-manager
{{- end -}}

{{/*
The resources block: an explicit .Values.resources wins over the preset.
*/}}
{{- define "tco.resources" -}}
{{- if .Values.resources -}}
{{ toYaml .Values.resources }}
{{- else -}}
{{- $preset := index .Values.resourcesPresets (.Values.resourcesPreset | default "small") -}}
{{- if not $preset -}}
{{- fail (printf "resourcesPreset %q is not one of the presets in values.yaml" .Values.resourcesPreset) -}}
{{- end -}}
{{ toYaml $preset }}
{{- end -}}
{{- end -}}

{{/*
Manager args. Empty values are skipped so the operator's own defaults apply.
*/}}
{{- define "tco.args" -}}
{{- if .Values.leaderElection }}
- --leader-elect
{{- end }}
- --health-probe-bind-address=:{{ .Values.healthProbe.port }}
{{- if .Values.metrics.enabled }}
- --metrics-bind-address=:{{ .Values.metrics.service.port }}
- --metrics-secure=true
{{- else }}
- --metrics-bind-address=0
{{- end }}
{{- with .Values.config.scanInterval }}
- --scan-interval={{ . }}
{{- end }}
{{- with .Values.config.cleanupInterval }}
- --cleanup-interval={{ . }}
{{- end }}
{{- with .Values.config.scanTimeout }}
- --tls-check-timeout={{ . }}
{{- end }}
{{- with .Values.config.workers }}
- --workers={{ . }}
{{- end }}
{{- with .Values.config.rateLimit }}
- --rate-limit={{ . }}
{{- end }}
{{- with .Values.config.rateBurst }}
- --rate-burst={{ . }}
{{- end }}
{{- with .Values.config.includeNamespaces }}
- --include-namespaces={{ . }}
{{- end }}
{{- with .Values.config.excludeNamespaces }}
- --exclude-namespaces={{ . }}
{{- end }}
{{- with .Values.config.pqcPolicy }}
- --pqc-policy={{ . }}
{{- end }}
{{- if .Values.config.requirePQC }}
- --require-pqc
{{- end }}
{{- with .Values.config.logFormat }}
- --log-format={{ . }}
{{- end }}
{{- with .Values.config.logLevel }}
- --log-level={{ . }}
{{- end }}
{{- range .Values.config.extraArgs }}
- {{ . }}
{{- end }}
{{- end -}}
