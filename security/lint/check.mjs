import { readFileSync, readdirSync, mkdirSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve, relative, sep } from 'node:path';
import { parse } from 'parse5';
import { ESLint } from 'eslint';
import js from '@eslint/js';
import globals from 'globals';
import stylelint from 'stylelint';
import standard from 'stylelint-config-standard';

const files = dir => readdirSync(dir, { recursive: true, withFileTypes: true })
  .filter(e => e.isFile()).map(e => relative(process.cwd(), resolve(e.parentPath, e.name)).split(sep).join('/')).sort();
const app = files('flaskr');
const out = 'lint-results';
mkdirSync(out, { recursive: true });
const save = (name, data) => writeFileSync(out + '/' + name, JSON.stringify(data, null, 2));
async function check(tool, run) {
  try {
    const { targets, findings } = await run();
    if (!targets.length) throw Error('Нет входных файлов');
    save(tool + '.json', { targets, findings });
    const text = tool + ': проверено ' + targets.length + ', замечаний ' + findings.length;
    console.log('::notice title=' + tool + '::' + text);
    if (process.env.GITHUB_STEP_SUMMARY)
      writeFileSync(process.env.GITHUB_STEP_SUMMARY, '- ' + text + '\n', { flag: 'a' });
  } catch (error) {
    save(tool + '-error.json', { error: error.message });
    console.error('::error title=' + tool + '::Проверка не завершена', error);
    process.exitCode = 1;
  }
}

await check('ESLint', async () => {
  const lint = new ESLint({ overrideConfigFile: true, overrideConfig: {
    languageOptions: { globals: globals.browser },
    rules: { ...js.configs.recommended.rules, 'no-eval': 'error', 'no-implied-eval': 'error', 'no-new-func': 'error' }
  }});
  const sources = [];
  function walk(node, file) {
    for (const attr of node.attrs || []) {
      if (/^on[a-z]+$/.test(attr.name)) {
        const line = node.sourceCodeLocation.attrs[attr.name].startLine;
        sources.push([file + ':' + line + ':' + attr.name, '(function(){' + attr.value + '\n});']);
      }
    }
    if (node.tagName === 'script' && !node.attrs.some(a => a.name === 'src')) {
      const type = node.attrs.find(a => a.name === 'type')?.value || '';
      if (!type || type === 'module' || /javascript/i.test(type))
        sources.push([file + ':' + node.sourceCodeLocation.startLine, node.childNodes.map(n => n.value).join('')]);
    }
    for (const child of node.childNodes || []) walk(child, file);
    if (node.content) walk(node.content, file);
  }
  for (const file of app) {
    if (file.endsWith('.html')) walk(parse(readFileSync(file, 'utf8'), { sourceCodeLocationInfo: true }), file);
    if (/\.[cm]?js$/.test(file)) sources.push([file, readFileSync(file, 'utf8')]);
  }
  const findings = [];
  for (const [source, code] of sources) {
    const [result] = await lint.lintText(code);
    for (const message of result.messages) findings.push({ source, ...message });
  }
  return { targets: sources.map(([source]) => source), findings };
});

await check('Stylelint', async () => {
  const targets = app.filter(f => f.endsWith('.css'));
  const { results } = await stylelint.lint({ files: targets, config: standard, configBasedir: resolve("security/lint") });
  const findings = results.flatMap(r => r.warnings.map(w => ({ source: relative(process.cwd(), r.source), ...w })));
  return { targets, findings };
});

await check('ShellCheck', async () => {
  const targets = files('deploy').filter(f => f.endsWith('.sh') || /^#!.*\bbash\b/.test(readFileSync(f, 'utf8')));
  const result = spawnSync('shellcheck', ['-f', 'json', ...targets], { encoding: 'utf8' });
  if (result.error || ![0, 1].includes(result.status)) throw result.error || Error(result.stderr);
  return { targets, findings: JSON.parse(result.stdout) };
});
