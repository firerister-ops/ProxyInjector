# ProxyInjector

This is the Windows x64 native project. Use [README](README.md) for supported configurations, [PIPELINE](PIPELINE.md) for the component boundaries and [TESTING](TESTING.md) for the existing checks. Review the matching code in `Injector`, `ProxyPayload`, `TestClient` and `BridgeTest` when a contract changes.

The project build entry is `build.bat`. Distinguish a successful build from a verified integration in a consuming application. Use test inputs for examples and remove proxy credentials from evidence.
