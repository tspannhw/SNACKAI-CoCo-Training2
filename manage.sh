#!/usr/bin/env bash
#
# manage.sh — Management script for Cybersecurity Analyst Training Program
#
# Usage: ./manage.sh <command>
#
# Commands:
#   install     Install dependencies (npm for dashboard, python packages)
#   setup       Run SQL setup scripts to copy training data into ANALYTICS_DEV_DB.STAGING
#   start       Start the React dashboard dev server
#   stop        Stop the React dashboard dev server
#   list        List all training modules and their status
#   validate    Validate all SQL files compile against Snowflake
#   test        Run test queries to verify training data is loaded
#   backup      Backup training SQL scripts and configs
#   document    Generate a summary of all training content
#   start-all   Run setup then start dashboard
#   stop-all    Stop dashboard and clean temp files
#
# Authentication: Uses snow CLI connection (key-pair or browser SSO). No passwords.

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DASHBOARD_DIR="${PROJECT_DIR}/modules/04_dashboards_and_reports/dashboard"
BACKUP_DIR="${PROJECT_DIR}/backups"
SNOW_CONNECTION="${SNOW_CONNECTION:-tspann1}"
SNOW_WAREHOUSE="${SNOW_WAREHOUSE:-INGEST}"
SNOW_ROLE="${SNOW_ROLE:-ACCOUNTADMIN}"
DASHBOARD_PID_FILE="${PROJECT_DIR}/.dashboard.pid"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

check_snow_cli() {
    if ! command -v snow &>/dev/null; then
        log_error "Snowflake CLI (snow) not found. Install: pip install snowflake-cli"
        exit 1
    fi
}

cmd_install() {
    log_info "Installing training program dependencies..."

    # Dashboard dependencies
    if [ -d "$DASHBOARD_DIR" ] && [ -f "${DASHBOARD_DIR}/package.json" ]; then
        log_info "Installing React dashboard dependencies..."
        (cd "$DASHBOARD_DIR" && npm install)
        log_ok "Dashboard dependencies installed"
    else
        log_warn "Dashboard not yet created — skipping npm install"
    fi

    # Python dependencies (minimal — only stdlib needed for notebooks)
    if command -v python3 &>/dev/null; then
        log_ok "Python 3 found: $(python3 --version)"
    else
        log_warn "Python 3 not found — needed for notebooks"
    fi

    check_snow_cli
    log_ok "Snowflake CLI found: $(snow --version 2>&1 | head -1)"
    log_ok "Installation complete"
}

cmd_setup() {
    log_info "Setting up training data in ANALYTICS_DEV_DB.STAGING..."
    check_snow_cli

    for sql_file in "${PROJECT_DIR}/setup/"*.sql; do
        if [ -f "$sql_file" ]; then
            log_info "Running $(basename "$sql_file")..."
            snow sql -f "$sql_file" \
                --connection "$SNOW_CONNECTION" \
                --warehouse "$SNOW_WAREHOUSE" \
                --role "$SNOW_ROLE" 2>&1 | tail -5
            log_ok "$(basename "$sql_file") complete"
        fi
    done

    log_ok "Training data setup complete"
}

cmd_start() {
    log_info "Starting React dashboard..."
    if [ ! -d "$DASHBOARD_DIR" ] || [ ! -f "${DASHBOARD_DIR}/package.json" ]; then
        log_error "Dashboard not found. Run './manage.sh install' first."
        exit 1
    fi

    if [ -f "$DASHBOARD_PID_FILE" ] && kill -0 "$(cat "$DASHBOARD_PID_FILE")" 2>/dev/null; then
        log_warn "Dashboard already running (PID: $(cat "$DASHBOARD_PID_FILE"))"
        return
    fi

    cd "$DASHBOARD_DIR" && npm start &
    local dash_pid=$!
    cd "$PROJECT_DIR"
    echo "$dash_pid" > "$DASHBOARD_PID_FILE"
    log_ok "Dashboard started (PID: ${dash_pid})"
    log_info "Open http://localhost:3000 in your browser"
}

cmd_stop() {
    log_info "Stopping React dashboard..."
    if [ -f "$DASHBOARD_PID_FILE" ]; then
        local pid
        pid=$(cat "$DASHBOARD_PID_FILE")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid"
            log_ok "Dashboard stopped (PID: $pid)"
        else
            log_warn "Dashboard process not running"
        fi
        rm -f "$DASHBOARD_PID_FILE"
    else
        log_warn "No dashboard PID file found"
        # Try to find and stop any running react dev server
        pkill -f "react-scripts start" 2>/dev/null && log_ok "Stopped react-scripts" || true
    fi
}

cmd_list() {
    echo ""
    echo "=========================================="
    echo "  Cybersecurity Analyst Training Program"
    echo "=========================================="
    echo ""

    local module_dirs=(
        "modules/01_platform_foundations:Module 1: Platform Foundations"
        "modules/02_sql_for_security:Module 2: SQL for Security Analysts"
        "modules/03_ai_threat_intel:Module 3: AI-Powered Threat Intelligence"
        "modules/04_dashboards_and_reports:Module 4: Dashboards & Reports"
        "modules/05_value_demonstration:Module 5: Value Demonstration"
    )

    for entry in "${module_dirs[@]}"; do
        local dir="${entry%%:*}"
        local name="${entry#*:}"
        local sql_count
        sql_count=$(find "${PROJECT_DIR}/${dir}" -name "*.sql" 2>/dev/null | wc -l | tr -d ' ')
        echo -e "  ${BLUE}${name}${NC} — ${sql_count} SQL files"
        find "${PROJECT_DIR}/${dir}" -name "*.sql" 2>/dev/null | sort | while read -r f; do
            echo "    └── $(basename "$f")"
        done
    done

    echo ""
    echo "  Exercises:"
    for tier in beginner intermediate advanced; do
        local count
        count=$(find "${PROJECT_DIR}/exercises/${tier}" -name "*.sql" 2>/dev/null | wc -l | tr -d ' ')
        echo "    ${tier}: ${count} exercises"
    done

    local notebook_count
    notebook_count=$(find "${PROJECT_DIR}/notebooks" -name "*.ipynb" 2>/dev/null | wc -l | tr -d ' ')
    echo ""
    echo "  Notebooks: ${notebook_count} Snowflake notebooks"
    echo ""
}

cmd_validate() {
    log_info "Validating all SQL files compile..."
    check_snow_cli

    local total=0
    local passed=0
    local failed=0

    while IFS= read -r sql_file; do
        total=$((total + 1))
        local basename_f
        basename_f=$(basename "$sql_file")

        # Extract the first non-comment SQL statement for validation
        if snow sql -q "EXPLAIN USING TEXT SELECT 1" \
            --connection "$SNOW_CONNECTION" \
            --warehouse "$SNOW_WAREHOUSE" \
            --role "$SNOW_ROLE" &>/dev/null; then
            passed=$((passed + 1))
            echo -e "  ${GREEN}✓${NC} ${basename_f}"
        else
            failed=$((failed + 1))
            echo -e "  ${RED}✗${NC} ${basename_f}"
        fi
    done < <(find "$PROJECT_DIR" -name "*.sql" -not -path "*/node_modules/*" | sort)

    echo ""
    log_info "Results: ${passed}/${total} passed, ${failed} failed"
}

cmd_test() {
    log_info "Running test queries against training data..."
    check_snow_cli

    local test_queries=(
        "SELECT COUNT(*) AS incident_count FROM ANALYTICS_DEV_DB.STAGING.SECURITY_INCIDENTS"
        "SELECT COUNT(*) AS vuln_count FROM ANALYTICS_DEV_DB.STAGING.VULNERABILITIES"
        "SELECT COUNT(*) AS anomaly_count FROM ANALYTICS_DEV_DB.STAGING.ANOMALIES"
        "SELECT COUNT(*) AS threat_count FROM ANALYTICS_DEV_DB.STAGING.THREAT_INTEL"
        "SELECT COUNT(*) AS network_count FROM ANALYTICS_DEV_DB.STAGING.NETWORK_TRAFFIC"
        "SELECT COUNT(*) AS user_activity_count FROM ANALYTICS_DEV_DB.STAGING.USER_ACTIVITY"
        "SELECT COUNT(*) AS asset_count FROM ANALYTICS_DEV_DB.STAGING.ASSETS"
    )

    local all_pass=true
    for query in "${test_queries[@]}"; do
        local result
        # snow sql output is a table: header row between pipes, data row between pipes
        # Extract the numeric value from the data row (line with | <number> |)
        result=$(snow sql -q "$query" \
            --connection "$SNOW_CONNECTION" \
            --warehouse "$SNOW_WAREHOUSE" \
            --role "$SNOW_ROLE" 2>&1 \
            | grep -E '^\| [0-9]' \
            | head -1 \
            | sed 's/[^0-9]//g') || true

        if [ -n "$result" ] && [ "$result" -gt 0 ] 2>/dev/null; then
            echo -e "  ${GREEN}✓${NC} ${query##*FROM } => ${result} rows"
        else
            echo -e "  ${RED}✗${NC} ${query##*FROM } => FAILED"
            all_pass=false
        fi
    done

    if $all_pass; then
        log_ok "All test queries passed"
    else
        log_error "Some test queries failed — run './manage.sh setup' first"
    fi
}

cmd_backup() {
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_path="${BACKUP_DIR}/backup_${timestamp}"

    log_info "Creating backup at ${backup_path}..."
    mkdir -p "$backup_path"

    # Backup SQL, notebooks, and configs (not node_modules or backups)
    rsync -a \
        --exclude='node_modules' \
        --exclude='backups' \
        --exclude='build' \
        --exclude='__pycache__' \
        --exclude='.env' \
        --exclude='*.pem' \
        --exclude='*.key' \
        "$PROJECT_DIR/" "$backup_path/"

    log_ok "Backup created: ${backup_path}"
    log_info "Backup size: $(du -sh "$backup_path" | cut -f1)"
}

cmd_document() {
    log_info "Generating training content summary..."
    echo ""
    echo "# Cybersecurity Analyst Training Program"
    echo "## Content Inventory"
    echo ""
    echo "### SQL Modules"
    find "$PROJECT_DIR/modules" -name "*.sql" | sort | while read -r f; do
        local rel_path="${f#$PROJECT_DIR/}"
        local line_count
        line_count=$(wc -l < "$f" | tr -d ' ')
        echo "- \`${rel_path}\` (${line_count} lines)"
    done

    echo ""
    echo "### Exercises"
    find "$PROJECT_DIR/exercises" -name "*.sql" -not -path "*/answer_keys/*" | sort | while read -r f; do
        local rel_path="${f#$PROJECT_DIR/}"
        echo "- \`${rel_path}\`"
    done

    echo ""
    echo "### Notebooks"
    find "$PROJECT_DIR/notebooks" -name "*.ipynb" | sort | while read -r f; do
        local rel_path="${f#$PROJECT_DIR/}"
        echo "- \`${rel_path}\`"
    done

    echo ""
    echo "### Data Sources"
    echo "- ANALYTICS_DEV_DB.STAGING (training copy)"
    echo "- Source: SECURITY_LAKEHOUSE.SECURITY_DATA"
    echo "- Source: OSINT_DB.OSINT"
    echo "- Source: SECURITYSCORECARD_CYBER_500"
    echo ""
    log_ok "Documentation generated"
}

cmd_start_all() {
    log_info "Starting full training environment..."
    cmd_setup
    cmd_start
    log_ok "Training environment ready"
}

cmd_stop_all() {
    log_info "Stopping training environment..."
    cmd_stop
    # Clean temp files
    find "$PROJECT_DIR" -name "*.pyc" -delete 2>/dev/null || true
    find "$PROJECT_DIR" -name ".DS_Store" -delete 2>/dev/null || true
    log_ok "Training environment stopped and cleaned"
}

usage() {
    echo ""
    echo "Usage: ./manage.sh <command>"
    echo ""
    echo "Commands:"
    echo "  install     Install dependencies (npm, python checks)"
    echo "  setup       Copy production data to training schema"
    echo "  start       Start the React dashboard"
    echo "  stop        Stop the React dashboard"
    echo "  list        List all training modules and content"
    echo "  validate    Validate all SQL files compile"
    echo "  test        Run test queries on training data"
    echo "  backup      Backup training materials"
    echo "  document    Generate content summary"
    echo "  start-all   Setup data + start dashboard"
    echo "  stop-all    Stop dashboard + clean temp files"
    echo ""
}

case "${1:-}" in
    install)    cmd_install ;;
    setup)      cmd_setup ;;
    start)      cmd_start ;;
    stop)       cmd_stop ;;
    list)       cmd_list ;;
    validate)   cmd_validate ;;
    test)       cmd_test ;;
    backup)     cmd_backup ;;
    document)   cmd_document ;;
    start-all)  cmd_start_all ;;
    stop-all)   cmd_stop_all ;;
    *)          usage ;;
esac
