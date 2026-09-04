#!/usr/bin/env bash
#
# Audit the dependencies a consumer of the published package actually installs.
#
# `npm audit` exits 1 for three unrelated reasons, and only one of them should
# fail a build:
#
#   - it found an advisory                  -> fail now, do not retry
#   - the registry is down or unreachable   -> retry with backoff
#   - npm sent a request the registry       -> fail now, with its own message;
#     rejected (a 4xx)                         retrying cannot fix a bad request
#
# npm reports all three the same way, `npm error audit endpoint returned an
# error`, so the HTTP status is what separates them. Matching on that phrase
# alone treated a 400 "Invalid package tree" as a transient outage and retried it
# three times before failing with the wrong explanation.
#
# Background: a 503 reddened CI on 2026-09-04 after npm spent seven minutes on
# its own internal retries, and the same step gates release.yml, where an outage
# would abort a publish and leave a signed tag with nothing shipped against it.
# npm's own retrying is capped here so each attempt fails in seconds.
#
# An audit that never ran still fails. Passing a gate that did not execute is how
# a security check quietly stops being one; this only makes the reason plain.
#
# Shared by ci.yml and release.yml so the two cannot drift apart.

set -uo pipefail

attempts=${AUDIT_ATTEMPTS:-3}
backoff=${AUDIT_BACKOFF_SECONDS:-15}

transport='ENOTFOUND|ETIMEDOUT|ECONNRESET|ECONNREFUSED|EAI_AGAIN'
transport+='|socket hang up|network timeout|request to .* failed'

# Which of the three happened, judged from npm's own output.
classify() {
  local out=$1 code

  # `npm warn audit 503 Service Unavailable - POST https://registry...`
  code=$(printf '%s\n' "$out" | grep -oiE '\baudit [0-9]{3}\b' | grep -oE '[0-9]{3}' | head -1)
  if [ -n "$code" ]; then
    case "$code" in
      429|5??) echo retry ;;
      *)       echo rejected ;;
    esac
    return
  fi

  if printf '%s\n' "$out" | grep -qiE "$transport"; then
    echo retry
  elif printf '%s\n' "$out" | grep -qi 'audit endpoint returned an error'; then
    echo retry   # an endpoint failure with no status; still not an advisory
  else
    echo advisory
  fi
}

for attempt in $(seq 1 "$attempts"); do
  if out=$(npm audit --omit=dev --audit-level=high \
             --fetch-retries=1 --fetch-timeout=60000 2>&1); then
    printf '%s\n' "$out"
    exit 0
  fi
  printf '%s\n' "$out"

  case "$(classify "$out")" in
    advisory)
      echo "::error::npm audit found an advisory in a production dependency"
      exit 1 ;;
    rejected)
      echo "::error::the registry rejected npm's audit request, so nothing was" \
           "audited. This is not an outage and will not pass on a re-run --" \
           "read npm's message above."
      exit 1 ;;
  esac

  if [ "$attempt" -lt "$attempts" ]; then
    delay=$((attempt * backoff))
    echo "::warning::the npm audit endpoint is unreachable" \
         "(attempt ${attempt}/${attempts}); retrying in ${delay}s"
    sleep "$delay"
  fi
done

echo "::error::the npm audit endpoint was unreachable after ${attempts} attempts," \
     "so production dependencies were never audited"
exit 1
