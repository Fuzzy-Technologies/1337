# ADR 0178 — Review retained Docker isolation declarations

Status: Accepted for the offline Docker inspect profile

## Context

An acknowledged Docker inspect acquisition can contain requests for container
isolation settings and a separately reported AppArmor profile. The existing
inventory preserves the original inspect bytes through its evidence owner.
The review needs attributable configuration facts without modifying existing
saved model objects or replay behavior.

## Decision

Add a read-only `runtime review-docker-isolation` action. It selects one exact
manifest acknowledged in the current workspace and verifies its original
import observation, bounded blob and saved container/image/host memberships.
Rows retain their original container array positions. Each selected entry
from `HostConfig.SecurityOpt` retains its original list index.

Select the Docker no-new-privileges boolean, the AppArmor option and the
Seccomp option. Admit the documented bare no-new-privileges flag and literal
boolean values supported by the Engine. Admit both Engine value delimiters
in saved data. Classify AppArmor and Seccomp as built-in, unconfined or custom
using their respective Engine spelling. The top-level `AppArmorProfile` has
its own reported category. Unknown settings stay null, and a recorded empty
option list stays distinguishable from a missing list. Malformed or repeated
selected declarations refuse the review.

The view exposes the selected categories and booleans. Custom path, name and
profile body values stay in the original evidence. Effective isolation remains
`not-assessed`. The current workspace and model must match their saved bases
after verification. Imports, canonical findings and storage stay under their
existing owners.

## Verification

Use the installed CLI to import a bounded owned inspect document and inspect
the exact acknowledged acquisition. Independently assert source digests and
positions, isolated selected values, case handling, and portable read-only
behavior after the source file is removed. Verify malformed and conflicting
declarations, absence of workspace acknowledgement, and changed model
memberships. Live runtime inventory and physical isolation acceptance remain
open under #149.

Docker reference for [container security options](https://docs.docker.com/reference/cli/docker/container/run/#security-opt),
[Engine parsing](https://github.com/moby/moby/blob/v28.2.2/daemon/daemon_unix.go),
and [inspect fields](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/ContainerInspectResponse/).
