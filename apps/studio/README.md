# Arkade Studio

Studio runs inside the [Arkade Playground](../../docs/playground.md) as its **Studio** tab.

## Build

`./playground/build.sh` builds everything, then `./playground/serve.sh` serves the Playground. To rebuild Studio alone, after `npm ci` in both packages:

```bash
npm --prefix packages/compiler-ir run build
npm --prefix apps/studio run build
```

The output lands in `apps/studio/dist-playground`, which the build script copies to `playground/studio/`.

## Layout

- `src/engine/`: plan, simulation, timeline, asset, packet and snapshot logic, with no DOM dependency.
- `src/`: the React UI. `examples/`: contract sources an example installs in the Explorer.
- `test/`: engine tests and browser journeys. `test/fixtures/` holds documents as an earlier build saved them, which must keep opening, and the generated source of one of them.

## Test

- `npm --prefix apps/studio test` runs the engine tests in Node. It needs Node 22.12 or newer for type stripping.
- `npm --prefix apps/studio run test:playground` runs the browser journeys against a built Playground. Install Chromium once with `npm --prefix apps/studio exec -- playwright install chromium`. Set `STUDIO_PLAYGROUND_ROOT` to test another built Playground.
