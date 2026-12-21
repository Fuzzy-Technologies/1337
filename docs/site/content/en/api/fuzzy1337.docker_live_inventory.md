# Local Docker container inventory

The Experimental `1337 runtime collect-docker` command records the configuration and reported state of one registered container on a local Linux Docker Engine. Supply its full ID, the HOST reference in the workspace, the Unix socket, and the absolute path and SHA-256 digest of the installed Docker CLI.

```bash
1337 runtime collect-docker WORKSPACE --container FULL_CONTAINER_ID --host HOST_REFERENCE \
  --docker DOCKER_EXECUTABLE --docker-sha256 EXECUTABLE_SHA256 --socket SOCKET --plan --json
```

Register and allow the returned artifact target in the workspace scope. Grant the SAFE capability `runtime.docker-inspect` for `inventory.docker-live` with the `local-docker-read` privilege. Use the same selection and replace `--plan` with the scope, policy, actor, read consent, run, current model and workspace revisions, and `--approve-local-read`. The [operator guide](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/RUNTIME_IMPORT.md#collect-a-selected-local-docker-workload) gives the full command.

`inventory_manifest` identifies the selected Docker output. `receipt` binds it to an execution record. The inventory includes configured privilege, resource associations and the config digest for the image. Commands, environment values, labels and health logs are omitted. A confirmed capture can be imported again using its retained manifest.

The Python functions below are Internal. The CLI is the supported operator interface.

::: fuzzy1337.docker_live_inventory
