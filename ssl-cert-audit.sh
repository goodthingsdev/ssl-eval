#!/bin/bash
#===============================================================================
# SSL Certificate Coverage Audit Script
# 
# Purpose: Determine which subdomains will fail when an existing TLS certificate
#          expires by verifying actual certificate coverage (SANs / wildcards)
#
# Author: Security DevOps Automation
# Platform: macOS (bash 3.x compatible, no GNU coreutils required)
# Dependencies: openssl, curl, jq
# Optional: subfinder (DNS-based subdomain discovery)
#===============================================================================

set -uo pipefail

#-------------------------------------------------------------------------------
# Configuration
#-------------------------------------------------------------------------------
TIMEOUT_SECONDS=10         # Connection/read timeout in seconds
EXPIRY_WARNING_DAYS=30     # Warn if cert expires within this many days
OUTPUT_DIR="./ssl-audit-results"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

#-------------------------------------------------------------------------------
# Colors for terminal output
#-------------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
WHITE='\033[1;37m'
NC='\033[0m' # No Color
BOLD='\033[1m'
DIM='\033[2m'

#-------------------------------------------------------------------------------
# Global temp directory (set in main)
#-------------------------------------------------------------------------------
TMP_DIR=""
INPUT_FILE=""

#-------------------------------------------------------------------------------
# Logging functions
#-------------------------------------------------------------------------------
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1" >&2
}

log_success() {
    echo -e "${GREEN}[OK]${NC} $1" >&2
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1" >&2
}

log_error() {
    echo -e "${RED}[FAIL]${NC} $1" >&2
}

log_header() {
    echo -e "\n${BOLD}${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${CYAN}  $1${NC}"
    echo -e "${BOLD}${CYAN}═══════════════════════════════════════════════════════════════${NC}\n"
}

#-------------------------------------------------------------------------------
# Determine if issuer is auto-renewing (Let's Encrypt, etc.)
#-------------------------------------------------------------------------------
get_issuer_type() {
    local issuer="$1"
    
    # Let's Encrypt - auto-renews via ACME
    if echo "$issuer" | grep -qi "Let's Encrypt"; then
        echo "AUTO"
        return
    fi
    
    # AWS Certificate Manager - auto-renews
    if echo "$issuer" | grep -qi "Amazon"; then
        echo "AWS_MANAGED"
        return
    fi
    
    # Cloudflare - auto-renews
    if echo "$issuer" | grep -qi "Cloudflare"; then
        echo "CLOUDFLARE"
        return
    fi
    
    # Google Trust Services - often auto-managed
    if echo "$issuer" | grep -qi "Google Trust"; then
        echo "GOOGLE_MANAGED"
        return
    fi
    
    # Manual renewal required
    echo "MANUAL"
}

get_issuer_description() {
    local issuer_type="$1"
    
    case "$issuer_type" in
        AUTO)
            echo "Let's Encrypt (auto-renews via ACME/certbot)"
            ;;
        AWS_MANAGED)
            echo "AWS Certificate Manager (auto-renews if properly configured)"
            ;;
        CLOUDFLARE)
            echo "Cloudflare (auto-managed)"
            ;;
        GOOGLE_MANAGED)
            echo "Google Trust Services (often auto-managed)"
            ;;
        MANUAL)
            echo "MANUAL RENEWAL REQUIRED"
            ;;
        *)
            echo "Unknown"
            ;;
    esac
}

#-------------------------------------------------------------------------------
# Validate required tools
#-------------------------------------------------------------------------------
check_dependencies() {
    log_header "Checking Dependencies"
    
    local missing_deps=""
    
    for cmd in openssl curl jq; do
        if command -v "$cmd" &>/dev/null; then
            log_success "$cmd is available: $(command -v "$cmd")"
        else
            log_error "$cmd is NOT installed"
            missing_deps="$missing_deps $cmd"
        fi
    done
    
    # Check optional subfinder
    if command -v subfinder &>/dev/null; then
        log_success "subfinder is available (optional): $(command -v subfinder)"
        SUBFINDER_AVAILABLE=true
    else
        log_warn "subfinder is NOT installed (optional - will skip DNS discovery)"
        SUBFINDER_AVAILABLE=false
    fi
    
    if [[ -n "$missing_deps" ]]; then
        echo -e "\n${RED}Missing required dependencies:$missing_deps${NC}"
        echo "Please install them before running this script."
        exit 1
    fi
}

#-------------------------------------------------------------------------------
# Discover subdomains via Certificate Transparency logs (crt.sh)
#-------------------------------------------------------------------------------
discover_subdomains_crtsh() {
    local domain="$1"
    local output_file="$2"
    
    log_info "Querying Certificate Transparency logs (crt.sh) for: $domain"
    
    local crtsh_response
    crtsh_response=$(curl -s --max-time 30 \
        "https://crt.sh/?q=%25.${domain}&output=json" 2>/dev/null || echo "[]")
    
    if [[ "$crtsh_response" == "[]" || -z "$crtsh_response" ]]; then
        log_warn "No results from crt.sh or connection failed"
        touch "$output_file"
        return 1
    fi
    
    echo "$crtsh_response" | jq -r '.[].name_value' 2>/dev/null | \
        tr ',' '\n' | \
        sed 's/^\*\.//' | \
        grep -E "^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$" | \
        grep -i "\.${domain}$\|^${domain}$" | \
        sort -u > "$output_file"
    
    local count
    count=$(wc -l < "$output_file" | tr -d ' ')
    log_success "Found $count subdomains via crt.sh"
    
    return 0
}

#-------------------------------------------------------------------------------
# Discover subdomains via subfinder (if available)
#-------------------------------------------------------------------------------
discover_subdomains_subfinder() {
    local domain="$1"
    local output_file="$2"
    
    if [[ "$SUBFINDER_AVAILABLE" != "true" ]]; then
        touch "$output_file"
        return 0
    fi
    
    log_info "Running subfinder DNS discovery for: $domain"
    
    subfinder -d "$domain" -all -silent 2>/dev/null > "$output_file" &
    local pid=$!
    local waited=0
    
    while kill -0 "$pid" 2>/dev/null && [[ $waited -lt 120 ]]; do
        sleep 1
        waited=$((waited + 1))
    done
    
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        log_warn "subfinder timed out after 120 seconds"
    else
        wait "$pid" 2>/dev/null || true
        local count
        count=$(wc -l < "$output_file" | tr -d ' ')
        log_success "Found $count subdomains via subfinder"
    fi
    
    return 0
}

#-------------------------------------------------------------------------------
# Merge and deduplicate subdomain lists
#-------------------------------------------------------------------------------
merge_subdomains() {
    local domain="$1"
    local crtsh_file="$2"
    local subfinder_file="$3"
    local output_file="$4"
    
    log_info "Merging and deduplicating subdomain lists..."
    
    {
        echo "$domain"
        cat "$crtsh_file" 2>/dev/null || true
        cat "$subfinder_file" 2>/dev/null || true
        if [[ -n "$INPUT_FILE" && -f "$INPUT_FILE" ]]; then
            log_info "Adding subdomains from input file: $INPUT_FILE"
            cat "$INPUT_FILE" 2>/dev/null || true
        fi
    } | grep -v "^\s*$" | \
        grep -v "^#" | \
        tr '[:upper:]' '[:lower:]' | \
        sort -u > "$output_file"
    
    local count
    count=$(wc -l < "$output_file" | tr -d ' ')
    log_success "Total unique subdomains to check: $count"
}

#-------------------------------------------------------------------------------
# Extract certificate information from a host
#-------------------------------------------------------------------------------
get_certificate_info() {
    local hostname="$1"
    local port="${2:-443}"
    local tmp_output_file="${TMP_DIR}/output_${hostname//[^a-zA-Z0-9]/_}.txt"
    
    (
        echo | openssl s_client \
            -servername "$hostname" \
            -connect "${hostname}:${port}" \
            -showcerts 2>/dev/null
    ) > "$tmp_output_file" &
    
    local pid=$!
    local waited=0
    
    while kill -0 "$pid" 2>/dev/null && [[ $waited -lt $TIMEOUT_SECONDS ]]; do
        sleep 1
        waited=$((waited + 1))
    done
    
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        echo "|||||||TIMEOUT"
        return 1
    fi
    
    wait "$pid" 2>/dev/null || true
    
    local cert_output
    cert_output=$(cat "$tmp_output_file" 2>/dev/null || echo "")
    
    if [[ -z "$cert_output" ]]; then
        echo "|||||||CONNECTION_FAILED"
        return 1
    fi
    
    if ! echo "$cert_output" | grep -q "BEGIN CERTIFICATE"; then
        echo "|||||||NO_CERTIFICATE"
        return 1
    fi
    
    local cert
    cert=$(echo "$cert_output" | openssl x509 2>/dev/null) || true
    
    if [[ -z "$cert" ]]; then
        echo "|||||||PARSE_ERROR"
        return 1
    fi
    
    local subject issuer expiry_raw expiry sans fingerprint
    
    subject=$(echo "$cert" | openssl x509 -noout -subject 2>/dev/null | sed 's/subject=//' | sed 's/subject= //')
    issuer=$(echo "$cert" | openssl x509 -noout -issuer 2>/dev/null | sed 's/issuer=//' | sed 's/issuer= //')
    expiry_raw=$(echo "$cert" | openssl x509 -noout -enddate 2>/dev/null | sed 's/notAfter=//')
    
    expiry=$(date -j -f "%b %d %H:%M:%S %Y %Z" "$expiry_raw" "+%Y-%m-%d" 2>/dev/null || echo "$expiry_raw")
    
    sans=$(echo "$cert" | openssl x509 -noout -text 2>/dev/null | \
        grep -A1 "Subject Alternative Name" | \
        tail -1 | \
        sed 's/^[[:space:]]*//' | \
        grep -oE 'DNS:[^,[:space:]]+' | \
        sed 's/DNS://g' | \
        tr '\n' ',' | \
        sed 's/,$//')
    
    fingerprint=$(echo "$cert" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | \
        sed 's/.*=//')
    
    echo "${subject}|${issuer}|${expiry}|${sans}|${fingerprint}|OK"
    return 0
}

#-------------------------------------------------------------------------------
# Check if hostname is covered by certificate SANs or wildcard
#-------------------------------------------------------------------------------
check_hostname_coverage() {
    local hostname="$1"
    local sans="$2"
    
    hostname=$(echo "$hostname" | tr '[:upper:]' '[:lower:]')
    sans=$(echo "$sans" | tr '[:upper:]' '[:lower:]')
    
    local OLD_IFS="$IFS"
    IFS=','
    for san in $sans; do
        san=$(echo "$san" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        
        if [[ "$san" == "$hostname" ]]; then
            echo "yes"
            IFS="$OLD_IFS"
            return 0
        fi
        
        if [[ "$san" == \*.* ]]; then
            local wildcard_base="${san#\*.}"
            if [[ "$hostname" == *".$wildcard_base" ]]; then
                local prefix="${hostname%.$wildcard_base}"
                if [[ "$prefix" != *"."* ]]; then
                    echo "yes"
                    IFS="$OLD_IFS"
                    return 0
                fi
            fi
        fi
    done
    IFS="$OLD_IFS"
    
    echo "no"
    return 0
}

#-------------------------------------------------------------------------------
# Calculate days until certificate expiry
#-------------------------------------------------------------------------------
days_until_expiry() {
    local expiry_date="$1"
    
    local expiry_epoch today_epoch
    
    expiry_epoch=$(date -j -f "%Y-%m-%d" "$expiry_date" "+%s" 2>/dev/null || echo "0")
    today_epoch=$(date "+%s")
    
    if [[ "$expiry_epoch" == "0" ]]; then
        echo "unknown"
        return
    fi
    
    local diff_seconds=$((expiry_epoch - today_epoch))
    local diff_days=$((diff_seconds / 86400))
    
    echo "$diff_days"
}

#-------------------------------------------------------------------------------
# Main audit function
#-------------------------------------------------------------------------------
run_audit() {
    local domain="$1"
    
    log_header "SSL Certificate Coverage Audit"
    echo -e "Target Domain: ${BOLD}$domain${NC}"
    echo -e "Timestamp: $(date)"
    if [[ -n "$INPUT_FILE" ]]; then
        echo -e "Additional subdomains from: ${BOLD}$INPUT_FILE${NC}"
    fi
    echo ""
    
    mkdir -p "$OUTPUT_DIR"
    
    TMP_DIR=$(mktemp -d)
    trap "rm -rf '$TMP_DIR'" EXIT
    
    local crtsh_file="$TMP_DIR/crtsh.txt"
    local subfinder_file="$TMP_DIR/subfinder.txt"
    local merged_file="$TMP_DIR/merged.txt"
    
    #---------------------------------------------------------------------------
    # Phase 1: Subdomain Discovery
    #---------------------------------------------------------------------------
    log_header "Phase 1: Subdomain Discovery"
    
    discover_subdomains_crtsh "$domain" "$crtsh_file"
    discover_subdomains_subfinder "$domain" "$subfinder_file"
    merge_subdomains "$domain" "$crtsh_file" "$subfinder_file" "$merged_file"
    
    #---------------------------------------------------------------------------
    # Phase 2: Certificate Retrieval & Analysis
    #---------------------------------------------------------------------------
    log_header "Phase 2: Certificate Analysis"
    
    local total_hosts ok_count fail_count error_count
    total_hosts=$(wc -l < "$merged_file" | tr -d ' ')
    ok_count=0
    fail_count=0
    error_count=0
    
    local csv_file="${OUTPUT_DIR}/ssl-audit_${domain}_${TIMESTAMP}.csv"
    echo "hostname,covered,expiry_date,days_until_expiry,issuer,renewal_type,fingerprint,status" > "$csv_file"
    
    local results_file="$TMP_DIR/results.txt"
    local errors_file="$TMP_DIR/errors.txt"
    local fail_file="$TMP_DIR/fails.txt"
    local detailed_file="$TMP_DIR/detailed.txt"
    local by_issuer_file="$TMP_DIR/by_issuer.txt"
    touch "$results_file" "$errors_file" "$fail_file" "$detailed_file" "$by_issuer_file"
    
    log_info "Analyzing $total_hosts hostnames..."
    echo ""
    
    local counter=0
    while IFS= read -r hostname || [[ -n "$hostname" ]]; do
        [[ -z "$hostname" ]] && continue
        
        counter=$((counter + 1))
        printf "\r  Processing: %d/%d - %-50s" "$counter" "$total_hosts" "$hostname" >&2
        
        local cert_info
        cert_info=$(get_certificate_info "$hostname")
        
        local subject issuer expiry sans fingerprint status
        subject=$(echo "$cert_info" | cut -d'|' -f1)
        issuer=$(echo "$cert_info" | cut -d'|' -f2)
        expiry=$(echo "$cert_info" | cut -d'|' -f3)
        sans=$(echo "$cert_info" | cut -d'|' -f4)
        fingerprint=$(echo "$cert_info" | cut -d'|' -f5)
        status=$(echo "$cert_info" | cut -d'|' -f6)
        
        if [[ "$status" != "OK" ]]; then
            echo "${hostname}	${status}" >> "$errors_file"
            echo "\"$hostname\",error,,,,,$status,CONNECTION_ERROR" >> "$csv_file"
            echo "${hostname}	ERROR	${status}	-	-	-	-	-" >> "$detailed_file"
            error_count=$((error_count + 1))
            continue
        fi
        
        local covered
        covered=$(check_hostname_coverage "$hostname" "$sans")
        
        local days_left
        days_left=$(days_until_expiry "$expiry")
        
        # Extract issuer info
        local issuer_cn issuer_org issuer_type renewal_desc
        issuer_cn=$(echo "$issuer" | grep -oE 'CN=[^,]+' | sed 's/CN=//' | head -1)
        issuer_org=$(echo "$issuer" | grep -oE 'O=[^,]+' | sed 's/O=//' | head -1)
        issuer_type=$(get_issuer_type "$issuer")
        renewal_desc=$(get_issuer_description "$issuer_type")
        
        # Build a readable issuer name
        local issuer_display="$issuer_cn"
        [[ -z "$issuer_display" ]] && issuer_display="$issuer_org"
        [[ -z "$issuer_display" ]] && issuer_display="Unknown"
        
        local final_status issue_desc
        if [[ "$covered" == "yes" ]]; then
            ok_count=$((ok_count + 1))
            final_status="OK"
            issue_desc="Covered"
        else
            fail_count=$((fail_count + 1))
            final_status="FAIL"
            issue_desc="NOT COVERED"
            echo "${hostname}	${sans}	${fingerprint}	${issuer_display}" >> "$fail_file"
        fi
        
        local clean_issuer
        clean_issuer=$(echo "$issuer" | tr ',' ';' | tr -d '"')
        
        echo "\"$hostname\",$covered,$expiry,$days_left,\"$clean_issuer\",$issuer_type,$fingerprint,$final_status" >> "$csv_file"
        echo "${hostname}	${covered}	${expiry}	${days_left}	${fingerprint}	${issuer_display}	${issuer_type}" >> "$results_file"
        
        # Store for per-subdomain report
        echo "${hostname}	${final_status}	${issue_desc}	${expiry}	${days_left}	${issuer_display}	${issuer_type}	${fingerprint}" >> "$detailed_file"
        
        # Store for grouping by issuer
        echo "${issuer_type}	${issuer_display}	${expiry}	${days_left}	${hostname}	${final_status}" >> "$by_issuer_file"
        
    done < "$merged_file"
    
    echo "" >&2
    echo "" >&2
    
    #---------------------------------------------------------------------------
    # Phase 3: Executive Summary
    #---------------------------------------------------------------------------
    log_header "EXECUTIVE SUMMARY"
    
    echo -e "${BOLD}Overall Results:${NC}"
    echo -e "  Total Subdomains Analyzed: ${BOLD}$total_hosts${NC}"
    echo -e "  ${GREEN}✓ Covered (OK):${NC}            $ok_count"
    echo -e "  ${RED}✗ Not Covered (FAIL):${NC}      $fail_count"
    echo -e "  ${YELLOW}? Connection Errors:${NC}       $error_count"
    echo ""
    
    #---------------------------------------------------------------------------
    # Phase 4: Certificates Grouped by Provider (CRITICAL SECTION)
    #---------------------------------------------------------------------------
    log_header "CERTIFICATES BY PROVIDER"
    
    echo -e "${BOLD}${WHITE}Understanding Renewal Types:${NC}"
    echo -e "  ${GREEN}AUTO${NC}         = Let's Encrypt - auto-renews via ACME/certbot (no action needed)"
    echo -e "  ${YELLOW}AWS_MANAGED${NC}  = AWS Certificate Manager - check ACM console"
    echo -e "  ${RED}MANUAL${NC}       = Requires manual renewal (purchase/upload new cert)"
    echo ""
    
    # Group by issuer type
    local manual_count=0
    local auto_count=0
    
    # Process MANUAL certificates first (most critical)
    echo -e "${RED}${BOLD}════════════════════════════════════════════════════════════════${NC}"
    echo -e "${RED}${BOLD}  ⚠ MANUAL RENEWAL REQUIRED (Action Needed!)${NC}"
    echo -e "${RED}${BOLD}════════════════════════════════════════════════════════════════${NC}"
    echo ""
    
    # Get unique issuers with MANUAL type
    local manual_issuers
    manual_issuers=$(grep "^MANUAL	" "$by_issuer_file" 2>/dev/null | cut -f2 | sort -u)
    
    if [[ -n "$manual_issuers" ]]; then
        for issuer_name in $manual_issuers; do
            # Get expiry for this issuer
            local issuer_expiry issuer_days
            issuer_expiry=$(grep "^MANUAL	${issuer_name}	" "$by_issuer_file" | head -1 | cut -f3)
            issuer_days=$(grep "^MANUAL	${issuer_name}	" "$by_issuer_file" | head -1 | cut -f4)
            
            local urgency_color="${NC}"
            local urgency_icon=""
            if [[ "$issuer_days" =~ ^[0-9]+$ ]]; then
                if [[ $issuer_days -le 7 ]]; then
                    urgency_color="${RED}"
                    urgency_icon="🚨 CRITICAL"
                elif [[ $issuer_days -le 30 ]]; then
                    urgency_color="${YELLOW}"
                    urgency_icon="⚠ EXPIRING SOON"
                fi
            fi
            
            echo -e "${BOLD}Provider: ${issuer_name}${NC}"
            echo -e "  Expiry: ${urgency_color}${BOLD}${issuer_expiry}${NC} (${urgency_color}${issuer_days} days${NC}) ${urgency_color}${urgency_icon}${NC}"
            echo -e "  ${DIM}Renewal: Manual purchase/upload required${NC}"
            echo -e "  Subdomains using this certificate:"
            
            grep "^MANUAL	${issuer_name}	" "$by_issuer_file" | while IFS=$'\t' read -r _ _ _ _ hostname cert_status; do
                local status_icon="✓"
                local status_color="${GREEN}"
                if [[ "$cert_status" == "FAIL" ]]; then
                    status_icon="✗"
                    status_color="${RED}"
                fi
                echo -e "    ${status_color}${status_icon}${NC} $hostname"
                manual_count=$((manual_count + 1))
            done
            echo ""
        done
    else
        echo -e "  ${GREEN}✓ No certificates requiring manual renewal${NC}"
        echo ""
    fi
    
    # Process AUTO (Let's Encrypt) certificates
    echo -e "${GREEN}${BOLD}════════════════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}${BOLD}  ✓ AUTO-RENEWING (Let's Encrypt)${NC}"
    echo -e "${GREEN}${BOLD}════════════════════════════════════════════════════════════════${NC}"
    echo ""
    
    local auto_issuers
    auto_issuers=$(grep "^AUTO	" "$by_issuer_file" 2>/dev/null | cut -f2 | sort -u)
    
    if [[ -n "$auto_issuers" ]]; then
        for issuer_name in $auto_issuers; do
            local issuer_expiry issuer_days
            issuer_expiry=$(grep "^AUTO	${issuer_name}	" "$by_issuer_file" | head -1 | cut -f3)
            issuer_days=$(grep "^AUTO	${issuer_name}	" "$by_issuer_file" | head -1 | cut -f4)
            
            echo -e "${BOLD}Provider: Let's Encrypt (${issuer_name})${NC}"
            echo -e "  Expiry: ${issuer_expiry} (${issuer_days} days)"
            echo -e "  ${DIM}Renewal: Automatic via ACME/certbot - no action needed${NC}"
            echo -e "  Subdomains using this certificate:"
            
            grep "^AUTO	${issuer_name}	" "$by_issuer_file" | while IFS=$'\t' read -r _ _ _ _ hostname cert_status; do
                local status_icon="✓"
                local status_color="${GREEN}"
                if [[ "$cert_status" == "FAIL" ]]; then
                    status_icon="✗"
                    status_color="${RED}"
                fi
                echo -e "    ${status_color}${status_icon}${NC} $hostname"
            done
            echo ""
        done
    else
        echo -e "  ${DIM}No Let's Encrypt certificates found${NC}"
        echo ""
    fi
    
    # Process AWS_MANAGED certificates
    local aws_issuers
    aws_issuers=$(grep "^AWS_MANAGED	" "$by_issuer_file" 2>/dev/null | cut -f2 | sort -u)
    
    if [[ -n "$aws_issuers" ]]; then
        echo -e "${CYAN}${BOLD}════════════════════════════════════════════════════════════════${NC}"
        echo -e "${CYAN}${BOLD}  ☁ AWS MANAGED (CloudFront/ACM)${NC}"
        echo -e "${CYAN}${BOLD}════════════════════════════════════════════════════════════════${NC}"
        echo ""
        
        for issuer_name in $aws_issuers; do
            local issuer_expiry issuer_days
            issuer_expiry=$(grep "^AWS_MANAGED	${issuer_name}	" "$by_issuer_file" | head -1 | cut -f3)
            issuer_days=$(grep "^AWS_MANAGED	${issuer_name}	" "$by_issuer_file" | head -1 | cut -f4)
            
            echo -e "${BOLD}Provider: AWS (${issuer_name})${NC}"
            echo -e "  Expiry: ${issuer_expiry} (${issuer_days} days)"
            echo -e "  ${DIM}Renewal: Check AWS Certificate Manager console${NC}"
            echo -e "  Subdomains using this certificate:"
            
            grep "^AWS_MANAGED	${issuer_name}	" "$by_issuer_file" | while IFS=$'\t' read -r _ _ _ _ hostname cert_status; do
                local status_icon="✓"
                local status_color="${GREEN}"
                if [[ "$cert_status" == "FAIL" ]]; then
                    status_icon="✗"
                    status_color="${RED}"
                fi
                echo -e "    ${status_color}${status_icon}${NC} $hostname"
            done
            echo ""
        done
    fi
    
    #---------------------------------------------------------------------------
    # Phase 5: Detailed Per-Subdomain Table
    #---------------------------------------------------------------------------
    log_header "DETAILED SUBDOMAIN STATUS"
    
    printf "${BOLD}%-40s %-6s %-12s %-5s %-20s %-8s${NC}\n" "SUBDOMAIN" "STATUS" "EXPIRY" "DAYS" "ISSUER" "RENEWAL"
    printf "%-40s %-6s %-12s %-5s %-20s %-8s\n" "$(printf '%.0s─' {1..40})" "$(printf '%.0s─' {1..6})" "$(printf '%.0s─' {1..12})" "$(printf '%.0s─' {1..5})" "$(printf '%.0s─' {1..20})" "$(printf '%.0s─' {1..8})"
    
    sort -t$'\t' -k5,5n -k1,1 "$detailed_file" | while IFS=$'\t' read -r hostname status issue expiry days_left issuer_display issuer_type fingerprint; do
        local status_color="" status_icon="" renewal_color=""
        
        if [[ "$status" == "OK" ]]; then
            if [[ "$days_left" =~ ^[0-9]+$ ]] && [[ $days_left -le $EXPIRY_WARNING_DAYS ]]; then
                status_color="${YELLOW}"
                status_icon="⚠"
            else
                status_color="${GREEN}"
                status_icon="✓"
            fi
        elif [[ "$status" == "FAIL" ]]; then
            status_color="${RED}"
            status_icon="✗"
        else
            status_color="${DIM}"
            status_icon="?"
        fi
        
        # Color renewal type
        case "$issuer_type" in
            MANUAL) renewal_color="${RED}" ;;
            AUTO) renewal_color="${GREEN}" ;;
            AWS_MANAGED) renewal_color="${CYAN}" ;;
            *) renewal_color="${NC}" ;;
        esac
        
        printf "${status_color}%-40s %s%-5s %-12s %-5s %-20s ${renewal_color}%-8s${NC}\n" \
            "${hostname:0:40}" "$status_icon" "$status" "${expiry:--}" "${days_left:--}" "${issuer_display:0:20}" "${issuer_type:--}"
    done
    
    echo ""
    
    #---------------------------------------------------------------------------
    # Phase 6: FAIL entries (not covered)
    #---------------------------------------------------------------------------
    if [[ $fail_count -gt 0 ]]; then
        log_header "⚠ CRITICAL: HOSTNAME MISMATCH"
        echo -e "${RED}${BOLD}These subdomains will show SSL errors - certificate does not cover hostname:${NC}\n"
        
        while IFS=$'\t' read -r hostname sans fingerprint issuer_display; do
            echo -e "  ${RED}✗ ${BOLD}$hostname${NC}"
            echo -e "    Certificate Issuer: $issuer_display"
            echo -e "    Certificate SANs: ${sans:-"(none)"}"
            echo -e "    ${DIM}The hostname is not in the certificate's Subject Alternative Names${NC}"
            echo ""
        done < "$fail_file"
    fi
    
    #---------------------------------------------------------------------------
    # Connection Errors
    #---------------------------------------------------------------------------
    if [[ $error_count -gt 0 ]]; then
        log_header "Connection Errors"
        echo -e "${YELLOW}These subdomains could not be reached (no HTTPS on port 443):${NC}\n"
        
        while IFS=$'\t' read -r hostname err_status; do
            echo -e "  ${YELLOW}?${NC} $hostname - $err_status"
        done < "$errors_file"
        echo ""
    fi
    
    #---------------------------------------------------------------------------
    # Output Files
    #---------------------------------------------------------------------------
    log_header "Output Files"
    echo -e "CSV Report: ${BOLD}$csv_file${NC}"
    
    local summary_file="${OUTPUT_DIR}/ssl-audit_${domain}_${TIMESTAMP}_summary.txt"
    {
        echo "SSL Certificate Coverage Audit Summary"
        echo "======================================"
        echo "Domain: $domain"
        echo "Date: $(date)"
        echo ""
        echo "RESULTS:"
        echo "  Total Subdomains: $total_hosts"
        echo "  Covered (OK): $ok_count"
        echo "  Not Covered (FAIL): $fail_count"
        echo "  Connection Errors: $error_count"
        echo ""
        echo "CERTIFICATES BY PROVIDER:"
        echo "-------------------------"
        echo ""
        echo "MANUAL RENEWAL REQUIRED:"
        grep "^MANUAL	" "$by_issuer_file" 2>/dev/null | sort -t$'\t' -k4,4n | while IFS=$'\t' read -r _ issuer_name expiry days hostname status; do
            printf "  %-40s %-12s %s days (%s)\n" "$hostname" "$expiry" "$days" "$issuer_name"
        done
        echo ""
        echo "AUTO-RENEWING (Let's Encrypt):"
        grep "^AUTO	" "$by_issuer_file" 2>/dev/null | sort -t$'\t' -k4,4n | while IFS=$'\t' read -r _ issuer_name expiry days hostname status; do
            printf "  %-40s %-12s %s days (%s)\n" "$hostname" "$expiry" "$days" "$issuer_name"
        done
        echo ""
        if [[ $fail_count -gt 0 ]]; then
            echo "HOSTNAME MISMATCH (Will show SSL errors):"
            while IFS=$'\t' read -r hostname sans fingerprint issuer_display; do
                echo "  - $hostname (issuer: $issuer_display)"
            done < "$fail_file"
        fi
    } > "$summary_file"
    
    echo -e "Summary File: ${BOLD}$summary_file${NC}"
    echo ""
    
    #---------------------------------------------------------------------------
    # Final Conclusion
    #---------------------------------------------------------------------------
    log_header "ACTION ITEMS"
    
    # Count manual certs expiring soon
    local manual_expiring_soon=0
    while IFS=$'\t' read -r issuer_type _ _ days _ _; do
        if [[ "$issuer_type" == "MANUAL" && "$days" =~ ^[0-9]+$ && $days -le $EXPIRY_WARNING_DAYS ]]; then
            manual_expiring_soon=$((manual_expiring_soon + 1))
        fi
    done < "$by_issuer_file"
    
    if [[ $manual_expiring_soon -gt 0 ]]; then
        echo -e "${RED}${BOLD}🚨 URGENT: $manual_expiring_soon subdomain(s) on MANUAL certificates expire within $EXPIRY_WARNING_DAYS days!${NC}"
        echo -e "${RED}   These require manual renewal - purchase and upload new certificate.${NC}"
        echo ""
        echo -e "${BOLD}Affected subdomains:${NC}"
        grep "^MANUAL	" "$by_issuer_file" | while IFS=$'\t' read -r _ issuer_name expiry days hostname _; do
            if [[ "$days" =~ ^[0-9]+$ && $days -le $EXPIRY_WARNING_DAYS ]]; then
                echo -e "  ${RED}✗${NC} $hostname (expires: $expiry, $days days) - Provider: $issuer_name"
            fi
        done
        echo ""
    fi
    
    if [[ $fail_count -gt 0 ]]; then
        echo -e "${RED}${BOLD}⚠ $fail_count subdomain(s) have HOSTNAME MISMATCH:${NC}"
        while IFS=$'\t' read -r hostname _ _ _; do
            echo -e "  ${RED}✗${NC} $hostname"
        done < "$fail_file"
        echo ""
    fi
    
    # Let's Encrypt status
    local le_count
    le_count=$(grep -c "^AUTO	" "$by_issuer_file" 2>/dev/null || echo "0")
    if [[ $le_count -gt 0 ]]; then
        echo -e "${GREEN}${BOLD}✓ $le_count subdomain(s) on Let's Encrypt - will auto-renew, no action needed.${NC}"
    fi
    
    if [[ $manual_expiring_soon -eq 0 && $fail_count -eq 0 ]]; then
        echo -e "${GREEN}${BOLD}✓ No critical issues found.${NC}"
    fi
    
    if [[ $error_count -gt 0 ]]; then
        echo ""
        echo -e "${YELLOW}Note: $error_count subdomain(s) could not be reached - verify manually.${NC}"
    fi
    
    echo ""
    echo -e "Full details: ${BOLD}$csv_file${NC}"
}

#-------------------------------------------------------------------------------
# Usage
#-------------------------------------------------------------------------------
usage() {
    echo "Usage: $0 [-f subdomains.txt] <domain>"
    echo ""
    echo "Options:"
    echo "  -f FILE    Additional subdomains to check (one per line)"
    echo ""
    echo "Examples:"
    echo "  $0 example.com"
    echo "  $0 -f my-subdomains.txt example.com"
    exit 1
}

#-------------------------------------------------------------------------------
# Main Entry Point
#-------------------------------------------------------------------------------
main() {
    while getopts "f:h" opt; do
        case $opt in
            f)
                INPUT_FILE="$OPTARG"
                if [[ ! -f "$INPUT_FILE" ]]; then
                    echo -e "${RED}Error: Input file not found: $INPUT_FILE${NC}"
                    exit 1
                fi
                ;;
            h)
                usage
                ;;
            *)
                usage
                ;;
        esac
    done
    shift $((OPTIND - 1))
    
    if [[ $# -lt 1 ]]; then
        usage
    fi
    
    local domain="$1"
    
    if ! echo "$domain" | grep -qE '^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$'; then
        echo -e "${RED}Error: Invalid domain format: $domain${NC}"
        exit 1
    fi
    
    check_dependencies
    run_audit "$domain"
}

main "$@"
