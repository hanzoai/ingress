# Hanzo Ingress Web UI

Access to Hanzo Ingress Web UI, ex: http://localhost:8080

## Interface

Hanzo Ingress Web UI provides 2 types of information:

- Providers with their backends and frontends information.
- Health of the web server.

## How to build (for backend developer)

Use the Makefile :

```shell
make build-image                # Generate Docker image.
make clean-webui generate-webui # Generate static contents in `webui/static/` folder.
```

## How to build (only for frontend developer)

- prerequisite: [Bun 1.3.9](https://bun.sh/)

- Go to the `webui/` directory

- To install dependencies:

  - `bun install`

- Build static Web UI:

  - `bun run build`

- Static contents are built in the `webui/static/` directory

**Do not manually change the files in the `webui/static/` directory**

The build allows to:
  - optimize all JavaScript
  - optimize all CSS
  - add a hash in the file names to prevent browser cache problems
  - bundle JavaScript cleanly with `Bun.build()`

## How to edit (only for frontend developer)

**Do not manually change the files in the `webui/static/` directory**

- Go to the `webui/` directory
- Edit files in `webui/src/`
- Create and populate the `.env` file using the values inside `.env.sample` file.
- Run in development mode :
  - `bun run dev`
- The application will be available at `http://localhost:3000/`. On development mode, the application will run with mocked data served by [Mock Service Worker](https://mswjs.io/).

## How to run tests

- Execute the following commands:
  - `bun test`
  - or `bun run test:watch` if you want them in watch mode

## Libraries

- [Bun](https://bun.sh/)
- [React](https://reactjs.org/)
- [Mock Service Worker](https://mswjs.io/)
