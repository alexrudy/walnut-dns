# Walnut DNS admin

A SvelteKit single-page app for the `walnut-api` JSON API.

## Serving it from walnut-api

Build the app first, then enable the `admin` feature. The files are embedded in
the binary, so rebuild both after changing the app.

```sh
npm --prefix admin ci
npm --prefix admin run build
cargo run -p walnut-api --features admin -- --config <FILE>
```

The interface is served at `/`, alongside the API at `/api`. Neither has any
authentication, so only listen on a trusted network.

## Cache

To browse and flush the recursive caches, run `walnut-server` on the same host
with a cache file set in its configuration:

```toml
[recursion]
cache = "/var/lib/walnut/cache.db"
```

Then give `walnut-api` the same file in its own configuration:

```toml
[cache]
path = "/var/lib/walnut/cache.db"
```

The server reads a relative path from the directory holding its configuration
file, but `walnut-api` reads it from its working directory, so prefer an absolute
path.

Both processes need to be able to write it.

## Developing

Run `walnut-api` (the feature isn't needed), then:

```sh
npm run dev
```

`/api` requests are proxied to `http://localhost:8080`; set `WALNUT_API_URL` to
change that (see `.env.example`).
