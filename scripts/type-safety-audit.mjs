import { writeFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sourceRoot = resolve(root, "src");
const configPath = resolve(root, "tsconfig.json");
const config = ts.readConfigFile(configPath, ts.sys.readFile);
if (config.error) {
  process.stderr.write(ts.flattenDiagnosticMessageText(config.error.messageText, "\n") + "\n");
  process.exitCode = 1;
} else {
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root, {
    noEmit: true,
  }, configPath);
  if (parsed.errors.length > 0) {
    for (const diagnostic of parsed.errors) {
      process.stderr.write(ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n") + "\n");
    }
    process.exitCode = 1;
  } else {
    const sourceFiles = parsed.fileNames.filter((file) =>
      resolve(file).startsWith(sourceRoot + sep) && file.endsWith(".ts")
    );
    const program = ts.createProgram(sourceFiles, {
      ...parsed.options,
      noEmit: true,
    });
    const checker = program.getTypeChecker();
    const findings = [];
    const categories = [
      "explicit-any",
      "explicit-unknown",
      "inferred-any",
      "type-assertion",
      "double-assertion",
      "non-null-assertion",
      "index-signature",
      "broad-record",
    ];

    function lineOf(node) {
      return node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).line + 1;
    }

    function sourceText(node) {
      return node.getText().replace(/\s+/g, " ").slice(0, 180);
    }

    function add(category, node, detail) {
      const file = relative(root, node.getSourceFile().fileName).split(sep).join("/");
      findings.push({
        category,
        file,
        line: lineOf(node),
        detail,
        excerpt: sourceText(node),
      });
    }

    function isAny(type) {
      return (type.flags & ts.TypeFlags.Any) !== 0;
    }

    function isBroadRecord(node) {
      if (!ts.isTypeReferenceNode(node) || !ts.isIdentifier(node.typeName) ||
          node.typeName.text !== "Record" || node.typeArguments?.length !== 2) {
        return false;
      }
      const [keyType, valueType] = node.typeArguments;
      const keyIsString = keyType.kind === ts.SyntaxKind.StringKeyword ||
        (ts.isLiteralTypeNode(keyType) && ts.isStringLiteral(keyType.literal));
      const valueIsBroad = valueType.kind === ts.SyntaxKind.AnyKeyword ||
        valueType.kind === ts.SyntaxKind.UnknownKeyword ||
        valueType.kind === ts.SyntaxKind.ObjectKeyword;
      return keyIsString && valueIsBroad;
    }

    function visit(node) {
      if (node.kind === ts.SyntaxKind.AnyKeyword) {
        add("explicit-any", node, "Explicit any type");
      } else if (node.kind === ts.SyntaxKind.UnknownKeyword) {
        add("explicit-unknown", node, "Explicit unknown type");
      }

      if (ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) {
        add(
          ts.isAsExpression(node) && ts.isAsExpression(node.expression)
            ? "double-assertion"
            : "type-assertion",
          node,
          "Type assertion; review whether the source is validated before narrowing",
        );
      }
      if (ts.isNonNullExpression(node)) {
        add("non-null-assertion", node, "Non-null assertion");
      }
      if (ts.isIndexSignatureDeclaration(node)) {
        add("index-signature", node, "Index signature; review key and value breadth");
      }
      if (isBroadRecord(node)) {
        add("broad-record", node, "Broad Record<string, any|unknown|object> type");
      }

      const inferredAnyCandidates = ts.isParameter(node) ||
        ts.isVariableDeclaration(node) ||
        ts.isPropertyDeclaration(node) ||
        ts.isPropertySignature(node) ||
        ts.isMethodDeclaration(node);
      if (inferredAnyCandidates && !node.type && node.name) {
        try {
          const type = checker.getTypeAtLocation(node.name);
          if (isAny(type)) {
            add("inferred-any", node.name, "Declaration has inferred any type");
          }
        } catch {
          // Some incomplete or malformed syntax nodes cannot be queried.
        }
      }

      ts.forEachChild(node, visit);
    }

    for (const sourceFile of program.getSourceFiles()) {
      const normalized = resolve(sourceFile.fileName);
      if (normalized.startsWith(sourceRoot + sep) && sourceFile.fileName.endsWith(".ts")) {
        visit(sourceFile);
      }
    }

    findings.sort((left, right) =>
      left.file.localeCompare(right.file) ||
      left.line - right.line ||
      left.category.localeCompare(right.category)
    );
    const counts = Object.fromEntries(categories.map((category) => [
      category,
      findings.filter((finding) => finding.category === category).length,
    ]));
    const diagnostics = ts.getPreEmitDiagnostics(program);
    const checkMode = process.argv.includes("--check");
    const blockingCategories = [
      "explicit-any",
      "inferred-any",
      "double-assertion",
      "non-null-assertion",
    ];
    const blockingFindings = findings.filter((finding) =>
      blockingCategories.includes(finding.category)
    );
    const lines = [
      "# Compiler-backed TypeScript source audit",
      "",
      "> Generated by `npm run audit:types`. Findings are review signals, not automatic defects. In particular, `unknown` is expected at untrusted-data boundaries and assertions may be justified after runtime validation.",
      "",
      `- Source files scanned: **${sourceFiles.length}**`,
      `- Compiler diagnostics in this project configuration: **${diagnostics.length}**`,
      `- Total findings: **${findings.length}**`,
      "",
      "## Summary",
      "",
      "| Category | Count |",
      "|---|---:|",
      ...categories.map((category) => `| ${category} | ${counts[category]} |`),
      "",
      "## Findings",
      "",
    ];

    if (findings.length === 0) {
      lines.push("No findings matched the configured syntax/type queries.", "");
    } else {
      lines.push("| Category | File:line | Detail | Source excerpt |", "|---|---|---|---|");
      for (const finding of findings) {
        const excerpt = finding.excerpt.replace(/\|/g, "\\|");
        lines.push(`| ${finding.category} | \`${finding.file}:${finding.line}\` | ${finding.detail} | \`${excerpt}\` |`);
      }
      lines.push("");
    }

    lines.push(
      "## Interpretation",
      "",
      "- Explicit and inferred `any` require review; document any exceptional use.",
      "- Explicit `unknown` is not inherently unsafe. Confirm that values are narrowed before domain use.",
      "- Assertions and non-null assertions require local invariant evidence or a documented adapter boundary.",
      "- Index signatures and broad records should remain at genuinely dynamic boundaries where possible.",
      "- Compiler diagnostics are reported separately from findings; use `npm run typecheck` and `npm run typecheck:test` for the project's manual validation gates.",
      "",
    );
    const report = lines.join("\n");
    if (process.argv.includes("--write")) {
      const outputPath = resolve(root, "docs/TYPE_SAFETY_AUDIT_AST.md");
      writeFileSync(outputPath, report, "utf8");
      process.stdout.write(`Wrote ${relative(root, outputPath)}\n`);
    } else {
      process.stdout.write(report);
    }
    if (checkMode) {
      if (diagnostics.length > 0 || blockingFindings.length > 0) {
        process.stderr.write(
          `Type-safety audit check failed: ${diagnostics.length} compiler diagnostic(s), ${blockingFindings.length} blocking finding(s).\\n`,
        );
        process.exitCode = 1;
      } else {
        process.stdout.write(
          "Type-safety audit check passed: no explicit/inferred any, double assertions, non-null assertions, or compiler diagnostics.\\n",
        );
      }
    }
  }
}
