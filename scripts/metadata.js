"use strict";

const { visit } = require("jsonc-parser");
const { parse } = require("smol-toml");

function text(input) {
  if (typeof input === "string") return input;
  return new TextDecoder("utf-8", { fatal: true }).decode(input);
}

function parseToml(input) {
  return parse(text(input));
}

// JSON.parse checks the grammar, but loses duplicate keys and the original
// spelling of numbers. Inspect the original tokens before trusting a receipt.
function parseStrictJson(input, onNumber) {
  const source = text(input);
  const result = JSON.parse(source);
  const objects = [];
  visit(source, {
    onObjectBegin() { objects.push(new Set()); },
    onObjectEnd() { objects.pop(); },
    onObjectProperty(key) {
      const fields = objects.at(-1);
      if (fields.has(key)) throw new Error("duplicate JSON field");
      fields.add(key);
    },
    onLiteralValue(value, offset, length, line, column, path) {
      if (typeof value === "number") onNumber?.(path(), source.slice(offset, offset + length));
    },
    onError() { throw new Error("invalid JSON input"); },
  }, { disallowComments: true, allowTrailingComma: false });
  return result;
}

module.exports = { parseToml, parseStrictJson };
