#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  ./finalize_key.sh -i <input.gpg> [UID options] [options]

UID Options (provide at least one -n/--name or -u/--uid):
  -n, --name <name>           Name for UID (repeatable; bare name UID if no -e/--email given)
  -e, --email <email>         Optional email UID (repeatable; paired with the first -n/--name)
  -a, --extra-email <email>   Alias for -e/--email (repeatable)
  -u, --uid <full_uid>        Full custom UID string, repeatable
                              (e.g. "Alice", "Alice <a@example.com>", "Alice (Work) <b@work.com>")
      --comment <text>        Optional comment added to -n/-e generated UIDs

Other Options:
  -i, --input <file>          Matched secret key file from gpg-fingerprint-filter-gpu (*.gpg)
  -o, --out-dir <dir>         Output directory for exported clean keys [default: ./exported_keys]
  -t, --expires <expr>        Subkey expiration (e.g. 0, 1y, 2y, 2028-12-31) [default: 2y]
      --enc-algo <algo>       Encryption subkey algorithm [default: auto from primary]
      --third-algo <algo>     3rd subkey algorithm [default: auto from primary]
      --third-usage <usage>   3rd subkey usage: auth|sign [default: auth]
      --binary                Export binary .gpg files instead of ASCII-armored .asc
      --passphrase <pass>     Passphrase to protect the exported key (empty if omitted)
  -h, --help                  Show this help

Examples:
  # Name only (no email):
  ./finalize_key.sh -i key.gpg -n "Alice"

  # One name + multiple emails:
  ./finalize_key.sh -i key.gpg -n "Alice" -e alice@a.com -e alice@b.com

  # Multiple names / custom UID group:
  ./finalize_key.sh -i key.gpg -u "Alice" -u "Alice <alice@a.com>" -u "Alice Work <w@b.com>"
EOF
}

INPUT_GPG=""
NAMES=()
EMAILS=()
CUSTOM_UIDS=()
OUT_DIR="./exported_keys"
EXPIRES="2y"
ENC_ALGO=""
THIRD_ALGO=""
THIRD_USAGE="auth"
COMMENT=""
BINARY=0
PASSPHRASE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -i|--input)       INPUT_GPG="$2"; shift 2 ;;
    -n|--name)        NAMES+=("$2"); shift 2 ;;
    -e|--email|-a|--extra-email)
                      EMAILS+=("$2"); shift 2 ;;
    -u|--uid)         CUSTOM_UIDS+=("$2"); shift 2 ;;
    -o|--out-dir)     OUT_DIR="$2"; shift 2 ;;
    -t|--expires)     EXPIRES="$2"; shift 2 ;;
    --enc-algo)       ENC_ALGO="$2"; shift 2 ;;
    --third-algo)     THIRD_ALGO="$2"; shift 2 ;;
    --third-usage)    THIRD_USAGE="$2"; shift 2 ;;
    --comment)        COMMENT="$2"; shift 2 ;;
    --binary)         BINARY=1; shift ;;
    --passphrase)     PASSPHRASE="$2"; shift 2 ;;
    -h|--help)        usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "$INPUT_GPG" || ! -f "$INPUT_GPG" ]]; then
  echo "Error: input .gpg file not found: $INPUT_GPG" >&2
  exit 1
fi
if [[ "$THIRD_USAGE" != "auth" && "$THIRD_USAGE" != "sign" ]]; then
  echo "Error: --third-usage must be 'auth' or 'sign'." >&2
  exit 1
fi

format_uid() {
  local name="$1"
  local email="${2:-}"
  if [[ -n "$email" ]]; then
    if [[ -n "$COMMENT" ]]; then
      printf '%s (%s) <%s>' "$name" "$COMMENT" "$email"
    else
      printf '%s <%s>' "$name" "$email"
    fi
  else
    if [[ -n "$COMMENT" ]]; then
      printf '%s (%s)' "$name" "$COMMENT"
    else
      printf '%s' "$name"
    fi
  fi
}

# Build final ordered UID list (emails are optional; multiple names, emails, and custom UIDs allowed)
FINAL_UIDS=()
if [[ ${#NAMES[@]} -gt 0 ]]; then
  if [[ ${#EMAILS[@]} -gt 0 ]]; then
    # Pair first name with every email
    for email in "${EMAILS[@]}"; do
      FINAL_UIDS+=("$(format_uid "${NAMES[0]}" "$email")")
    done
    # Any additional -n names are added as bare name UIDs
    for ((i = 1; i < ${#NAMES[@]}; i++)); do
      FINAL_UIDS+=("$(format_uid "${NAMES[$i]}" "")")
    done
  else
    # No email supplied: every -n becomes a bare name UID
    for name in "${NAMES[@]}"; do
      FINAL_UIDS+=("$(format_uid "$name" "")")
    done
  fi
elif [[ ${#EMAILS[@]} -gt 0 ]]; then
  # Only email(s) given without -n
  for email in "${EMAILS[@]}"; do
    FINAL_UIDS+=("<${email}>")
  done
fi

for u in "${CUSTOM_UIDS[@]}"; do
  FINAL_UIDS+=("$u")
done

if [[ ${#FINAL_UIDS[@]} -eq 0 ]]; then
  echo "Error: provide at least one UID via -n/--name, -e/--email, or -u/--uid." >&2
  exit 1
fi

command -v gpg >/dev/null 2>&1 || { echo "Error: gpg is not installed." >&2; exit 1; }

umask 077
mkdir -p "$OUT_DIR"

TMP_GNUPG="$(mktemp -d)"
trap 'rm -rf "$TMP_GNUPG"' EXIT
chmod 700 "$TMP_GNUPG"

GPG_BASE=(gpg --homedir "$TMP_GNUPG" --batch --yes --no-tty --pinentry-mode loopback)
if [[ -n "$PASSPHRASE" ]]; then
  PASS_ARGS=(--passphrase "$PASSPHRASE")
else
  PASS_ARGS=(--passphrase "")
fi

# 1. Import raw artifact produced by gpg-fingerprint-filter-gpu
"${GPG_BASE[@]}" --allow-non-selfsigned-uid --import "$INPUT_GPG" >/dev/null

FPR="$("${GPG_BASE[@]}" --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')"
KEY_INFO="$("${GPG_BASE[@]}" --with-colons --list-keys "$FPR" | awk -F: '$1=="pub"{print $4 ":" $3 ":" $17; exit}')"
if [[ -z "$FPR" ]]; then
  echo "Error: failed to read imported primary key fingerprint." >&2
  exit 1
fi

IFS=':' read -r PK_ALGO PK_BITS PK_CURVE <<< "$KEY_INFO"

detect_algos() {
  case "$PK_ALGO" in
    1)  # RSA
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="rsa${PK_BITS}"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="rsa${PK_BITS}"
      ;;
    22) # Ed25519
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="cv25519"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="ed25519"
      ;;
    18) # cv25519
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="cv25519"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="ed25519"
      ;;
    19) # ECDSA
      local c="${PK_CURVE:-nistp256}"
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="$c"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="$c"
      ;;
    *)
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="default"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="default"
      ;;
  esac
}
detect_algos

# 2. Add new UID(s) (first UID becomes primary)
for uid_str in "${FINAL_UIDS[@]}"; do
  "${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-add-uid "$FPR" "$uid_str"
done

# 3. Delete original placeholder "NONAME" UID
NONAME_IDX="$("${GPG_BASE[@]}" --with-colons --list-keys "$FPR" | awk -F: '$1=="uid"{idx++; if ($10=="NONAME"){print idx; exit}}')"
if [[ -n "$NONAME_IDX" ]]; then
  printf 'uid %s\ndeluid\ny\nsave\n' "$NONAME_IDX" | \
    "${GPG_BASE[@]}" "${PASS_ARGS[@]}" --command-fd 0 --status-fd 2 --edit-key "$FPR" >/dev/null 2>&1 || {
      echo "Error: failed to remove placeholder NONAME UID." >&2
      exit 1
    }
fi

if "${GPG_BASE[@]}" --with-colons --list-keys "$FPR" | awk -F: '$1=="uid" && $10=="NONAME"{found=1} END{exit !found}'; then
  echo "Error: placeholder NONAME UID still present." >&2
  exit 1
fi

"${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-set-primary-uid "$FPR" "${FINAL_UIDS[0]}"

# 4. Complete the key to 3 keys total: primary + encryption subkey + 3rd subkey (auth/sign)
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-add-key "$FPR" "$ENC_ALGO" encr "$EXPIRES"
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-add-key "$FPR" "$THIRD_ALGO" "$THIRD_USAGE" "$EXPIRES"

# 5. Export clean, standalone key files with zero extra content
if [[ "$BINARY" -eq 1 ]]; then
  EXT="gpg"
  EXPORT_FLAGS=()
else
  EXT="asc"
  EXPORT_FLAGS=(--armor)
fi

PUB_FILE="${OUT_DIR}/${FPR}.pub.${EXT}"
SEC_FILE="${OUT_DIR}/${FPR}.sec.${EXT}"
SUB_FILE="${OUT_DIR}/${FPR}.sub.${EXT}"

"${GPG_BASE[@]}" "${EXPORT_FLAGS[@]}" --export "$FPR" > "$PUB_FILE"
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" "${EXPORT_FLAGS[@]}" --export-secret-keys "$FPR" > "$SEC_FILE"
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" "${EXPORT_FLAGS[@]}" --export-secret-subkeys "$FPR" > "$SUB_FILE"
chmod 600 "$SEC_FILE" "$SUB_FILE"
chmod 644 "$PUB_FILE"

echo "Done! Fingerprint preserved: $FPR"
echo "UIDs (${#FINAL_UIDS[@]}):"
for uid_str in "${FINAL_UIDS[@]}"; do
  echo "  - $uid_str"
done
echo "Exported files:"
echo "  Public key:      $PUB_FILE"
echo "  Full secret key: $SEC_FILE"
echo "  Secret subkeys:  $SUB_FILE"
echo
echo "Verification:"
"${GPG_BASE[@]}" --list-secret-keys --with-subkey-fingerprint "$FPR"
