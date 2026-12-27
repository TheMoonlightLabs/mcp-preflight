import { RULES } from './auditor.mjs';

export function toSarif(findings, toolVersion = '0.1.0') {
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.shortDescription },
    help: { text: r.help },
    defaultConfiguration: { level: r.severity === 'error' ? 'error' : 'warning' }
  }));

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === 'error' ? 'error' : 'warning',
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: { startLine: 1 }
        }
      }
    ]
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcp-preflight',
            version: toolVersion,
            informationUri: 'https://github.com/TheMoonlightLabs/mcp-preflight',
            rules
          }
        },
        results
      }
    ]
  };
}
