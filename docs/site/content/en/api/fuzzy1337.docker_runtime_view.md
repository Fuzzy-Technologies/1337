# Internal retained Docker inspect views

`ViewRetainedDockerImageUse` verifies one selected original Docker inspect
manifest, one successful native image scan completion and one explicit config
image. The bounded result identifies the saved workspace and model, original
import observation and scan receipt, and every admitted matching source
occurrence. Each row gives an original array position, canonical containment
and image-use references, and source-reported state.

`ViewRetainedDockerIsolation` selects one acknowledged Docker inspect
manifest and reviews the requested no-new-privileges, AppArmor and Seccomp
settings alongside the reported AppArmor category. The bounded result
preserves original positions and keeps effective isolation unassessed.

`runtime review-docker-lifecycle` reads the explicitly selected retained inspect
original and reports its restart count and restarting, paused and out-of-memory
flags. Each supplied value carries its original JSON Pointer.

::: fuzzy1337.docker_runtime_view
