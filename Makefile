# Convenience wrapper for deploying the KMS Data Protection Insights solution.
#
# The important target is `deploy`: it derives pDashboardVersion from a hash of the
# QuickSight analysis definition before deploying, so the published dashboard is
# republished exactly when the analysis changes. Bumping that parameter by hand
# works but fails silently when you forget -- see scripts/sync-dashboard-version.py.
#
# Everything else is a thin shortcut around sam.

CONFIG ?= samconfig.toml
REGION ?= $(shell awk -F'"' '/^[[:space:]]*region[[:space:]]*=/{print $$2; exit}' $(CONFIG) 2>/dev/null)
PYTHON ?= python3

ROOT_TEMPLATE      := template.yml
ANALYTICS_TEMPLATE := kms-analytics-stack/kms-insights-analytics-template.yml
COLLECTOR_TEMPLATE := kms-data-collector-stack/kms-insights-data-template.yml
TEMPLATES          := $(ROOT_TEMPLATE) $(ANALYTICS_TEMPLATE) $(COLLECTOR_TEMPLATE)

.PHONY: help validate lint build deploy deploy-changeset dashboard-version sync-dashboard-version preflight

help:
	@echo "Targets:"
	@echo "  validate           sam validate every template"
	@echo "  lint               cfn-lint every template (requires cfn-lint on PATH)"
	@echo "  build              sam build"
	@echo "  deploy             derive pDashboardVersion, build, then deploy"
	@echo "  deploy-changeset   same as deploy but stops after creating the changeset"
	@echo "  dashboard-version  print the derived pDashboardVersion without changing anything"
	@echo ""
	@echo "Variables: CONFIG=$(CONFIG)  REGION=$(REGION)"

validate:
	@for t in $(TEMPLATES); do \
	  printf '%-56s ' "$$t"; \
	  sam validate --template "$$t" $(if $(REGION),--region $(REGION),) >/dev/null 2>&1 \
	    && echo OK || { echo FAILED; sam validate --template "$$t" $(if $(REGION),--region $(REGION),); exit 1; }; \
	done

lint:
	@command -v cfn-lint >/dev/null 2>&1 || { echo "cfn-lint not found on PATH; pip install cfn-lint"; exit 1; }
	@# E0000 means cfn-lint could not parse the file and therefore validated nothing.
	@# Treat it as a hard failure, never as an accepted finding.
	cfn-lint $(TEMPLATES)

dashboard-version:
	@$(PYTHON) scripts/sync-dashboard-version.py --print-only

sync-dashboard-version:
	@$(PYTHON) scripts/sync-dashboard-version.py --config $(CONFIG)

build:
	sam build

# Show what is about to be deployed, and refuse if the config still has the
# sample's placeholders. Deploying with the wrong samconfig is an easy mistake:
# it decides the region, the stack name and which QuickSight user owns the
# analysis, none of which are visible in the sam output until it is too late.
preflight:
	@test -f $(CONFIG) || { echo "ERROR: $(CONFIG) not found. Copy samconfig.toml.sample and fill it in."; exit 1; }
	@if grep -q '<YOUR_' $(CONFIG); then \
	  echo "ERROR: $(CONFIG) still contains <YOUR_...> placeholders from samconfig.toml.sample."; exit 1; \
	fi
	@echo "About to deploy using $(CONFIG):"
	@awk -F'"' '/^[[:space:]]*stack_name[[:space:]]*=/{printf "  stack   : %s\n",$$2} \
	            /^[[:space:]]*region[[:space:]]*=/{printf "  region  : %s\n",$$2}' $(CONFIG)
	@awk 'match($$0,/pQuickSightUserNameArn=\\?"[^"\\]*/){ \
	        s=substr($$0,RSTART,RLENGTH); sub(/.*quicksight:/,"",s); \
	        split(s,a,":"); printf "  qs user : account %s in %s\n",a[2],a[1]}' $(CONFIG)
	@echo ""

deploy: preflight sync-dashboard-version build
	sam deploy --config-file $(CONFIG)

deploy-changeset: preflight sync-dashboard-version build
	sam deploy --config-file $(CONFIG) --no-execute-changeset
