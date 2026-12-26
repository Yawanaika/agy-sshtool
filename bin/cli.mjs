#!/usr/bin/env node
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runPluginCli } from 'agy-plugin-kit/cli';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

runPluginCli({
  pluginName: 'agy-sshtool',
  displayName: 'AGY SSH Tool',
  tagline: 'Dedicated Antigravity (AGY) SSH & remote operations plugin',
  pkgRoot: path.resolve(__dirname, '..'),
  bundleEntries: [
    'plugin.json',
    'mcp_config.json',
    'package.json',
    'package-lock.json',
    'README.md',
    'README.zh.md',
    'CHANGELOG.md',
    'LICENSE',
    'assets',
    'rules',
    'skills',
    'dist',
    'bin',
  ],
});
