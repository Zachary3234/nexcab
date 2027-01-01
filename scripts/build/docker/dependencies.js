"use strict";

// Resolve script imports from the locked install, even if the host has node_modules.
const { pathToFileURL } = require("node:url");
const path = require("node:path");
const roots = ["scripts", "tests"].map(dir => pathToFileURL(path.resolve(dir) + path.sep).href);
const locked = require("node:module").createRequire(path.join(process.env.HOME, "package.json"));
require("node:module").registerHooks({
  resolve(specifier, context, next) {
    if (roots.some(root => context.parentURL?.startsWith(root)) && /^[a-z@]/.test(specifier)) {
      return next(locked.resolve(specifier), context);
    }
    return next(specifier, context);
  },
});
