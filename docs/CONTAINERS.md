# Container development

The M3 container packages the workbench with its locked development environment. From the repository root, render the Compose configuration and build the development image.

```sh
docker compose config
docker compose build workbench
docker compose run --rm workbench 1337 --version
```

Use a new local directory for the [saved workspace example](QUICKSTART.md). The CI container job exercises the installed release distribution under network isolation. The image and developer checkout are separate from the wheel and source distribution published to PyPI.
