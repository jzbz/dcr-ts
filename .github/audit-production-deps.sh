#!/usr/bin/env bash
#
# Audit the dependencies a consumer of the published package actually installs.
#
# `npm audit` exits 1 for two unrelated reasons: it found an advisory, or it
# could not reach the registry's audit endpoint. Only the first should fail a
# build. The second did, on 2026-09-04, when a 503 reddened CI after npm spent
# seven minutes on its own internal retries — and the same step gates a release,
# where an outage would abort a publish rather than merely annoy someone.
#
# So an advisory fails on the first attempt, since retrying only delays the
# report, while an unreachable registry is retried with backoff. npm's own
# retrying is capped so each attempt fails in seconds rather than minutes.
#
# An audit that never ran is still a failure, not a silent pass. Passing a gate
# that did not execute is how a security check quietly stops being one; this
# only makes the reason unambiguous in the log.
#
# Shared by ci.yml and release.yml so the two cannot drift apart.

set -uo pipefail

attempts=${AUDIT_ATTEMPTS:-3}
backoff=${AUDIT_BACKOFF_SECONDS:-15}

# Anything matching this means the audit did not run, as opposed to the audit
# having found something. Matched case-insensitively against npm's own output.
unreachable='audit endpoint returned an error'
unreachable+='|ENOTFOUND|ETIMEDOUT|ECONNRESET|ECONNREFUSED|EAI_AGAIN'
unreachable+='|socket hang up|network timeout|request to .* failed'
unreachable+='|Service Unavailable|Bad Gateway|Gateway Time-?out|Too Many Requests'
unreachable+='|50[0-9] |429 '

for attempt in $(seq 1 "$attempts"); do
  if out=$(npm audit --omit=dev --audit-level=high \
             --fetch-retries=1 --fetch-timeout=60000 2>&1); then
    printf '%s\n' "$out"
    exit 0
  fi
  printf '%s\n' "$out"

  if ! printf '%s\n' "$out" | grep -qiE "$unreachable"; then
    echo "::error::npm audit found an advisory in a production dependency"
    exit 1
  fi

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
