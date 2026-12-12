// ADR-0005: read-only Outlook contacts and OneDrive files.
// These tests pin the scope widening: the new tools are GET only, they add
// exactly Contacts.Read and Files.Read, no flag unlocks a write on them, and
// their responses are wrapped as untrusted content.
import { readFileSync } from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it, vi } from 'vitest';
import { buildScopesFromEndpoints } from '../src/auth.js';
import { registerGraphTools } from '../src/graph-tools.js';
import type { GraphClient } from '../src/graph-client.js';
import { isToolAllowedByPolicy } from '../src/security/write-policy.js';
import { getCombinedPresetPattern } from '../src/tool-categories.js';

vi.mock('../src/logger.js', () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const __dirname = path.dirname(fileURLToPath(import.meta.url));

interface Endpoint {
  toolName: string;
  pathPattern: string;
  method: string;
  scopes?: string[];
  workScopes?: string[];
  skipEncoding?: string[];
  returnDownloadUrl?: boolean;
}

const endpoints: Endpoint[] = JSON.parse(
  readFileSync(path.join(__dirname, '..', 'src', 'endpoints.json'), 'utf8')
);

const CONTACT_TOOLS = ['list-outlook-contacts', 'get-outlook-contact'];
const FILE_TOOLS = [
  'list-drives',
  'get-drive-root-item',
  'list-folder-files',
  'get-drive-item',
  'search-onedrive-files',
];
const NEW_TOOLS = [...CONTACT_TOOLS, ...FILE_TOOLS];

// scopes + workScopes before ADR-0005 (main 8ea7b15), plus the two new reads.
const EXPECTED_ALL_SCOPES = [
  'Calendars.Read',
  'Calendars.Read.Shared',
  'Calendars.ReadWrite',
  'Contacts.Read',
  'Files.Read',
  'Mail.Read',
  'Mail.Read.Shared',
  'Mail.ReadWrite',
  'Mail.Send',
  'Mail.Send.Shared',
  'MailboxSettings.Read',
  'MailboxSettings.ReadWrite',
];

function isContactsOrFiles(e: Endpoint): boolean {
  return (e.scopes ?? []).concat(e.workScopes ?? []).some((s) => /^(Contacts|Files)\./.test(s));
}

describe('ADR-0005 — contacts and OneDrive endpoints', () => {
  it('exposes every expected contact and file tool', () => {
    const names = endpoints.map((e) => e.toolName);
    for (const tool of NEW_TOOLS) {
      expect(names).toContain(tool);
    }
  });

  it('every contacts/files endpoint is a GET with Contacts.Read or Files.Read only', () => {
    const surface = endpoints.filter(isContactsOrFiles);
    expect(surface.map((e) => e.toolName).sort()).toEqual([...NEW_TOOLS].sort());
    for (const e of surface) {
      expect(e.method, e.toolName).toBe('get');
      expect(e.workScopes, e.toolName).toBeUndefined();
      for (const s of e.scopes ?? []) {
        expect(['Contacts.Read', 'Files.Read'], `${e.toolName} → ${s}`).toContain(s);
      }
    }
  });

  it('adds no Microsoft permission other than Contacts.Read and Files.Read', () => {
    const all = new Set<string>();
    for (const e of endpoints) {
      (e.scopes ?? []).forEach((s) => all.add(s));
      (e.workScopes ?? []).forEach((s) => all.add(s));
    }
    expect([...all].sort()).toEqual(EXPECTED_ALL_SCOPES);
  });

  it('no drive endpoint downloads file content (302 off the egress allowlist)', () => {
    const contentPaths = endpoints.filter(
      (e) => /\/drives?\//.test(e.pathPattern) && /\/content$/.test(e.pathPattern)
    );
    expect(contentPaths).toEqual([]);
  });

  it('search keeps URL-encoding its q parameter (no path injection)', () => {
    const search = endpoints.find((e) => e.toolName === 'search-onedrive-files');
    expect(search?.skipEncoding).toBeUndefined();
  });
});

describe('ADR-0005 — scopes requested from Microsoft', () => {
  it('default read-only policy requests Contacts.Read and Files.Read', () => {
    const scopes = buildScopesFromEndpoints();
    expect(scopes).toContain('Contacts.Read');
    expect(scopes).toContain('Files.Read');
  });

  it('even with --enable-send and --enable-write, no contacts/files write scope', () => {
    const scopes = buildScopesFromEndpoints(false, undefined, { mail: true, calendar: true });
    expect(scopes.filter((s) => /^(Contacts|Files)\./.test(s)).sort()).toEqual([
      'Contacts.Read',
      'Files.Read',
    ]);
  });

  it('--preset mail,calendar does not request the new scopes', () => {
    const scopes = buildScopesFromEndpoints(false, getCombinedPresetPattern(['mail', 'calendar']));
    expect(scopes).not.toContain('Contacts.Read');
    expect(scopes).not.toContain('Files.Read');
  });

  it('--preset files requests Files.Read only', () => {
    expect(buildScopesFromEndpoints(false, getCombinedPresetPattern(['files']))).toEqual([
      'Files.Read',
    ]);
  });

  it('--preset contacts requests Contacts.Read only', () => {
    expect(buildScopesFromEndpoints(false, getCombinedPresetPattern(['contacts']))).toEqual([
      'Contacts.Read',
    ]);
  });
});

describe('ADR-0005 — write policy stays closed on contacts and files', () => {
  const allOn = { mail: true, calendar: true };
  it.each([
    ['create-outlook-contact', 'post'],
    ['update-outlook-contact', 'patch'],
    ['delete-outlook-contact', 'delete'],
    ['upload-file-content', 'put'],
    ['delete-onedrive-file', 'delete'],
    ['create-onedrive-folder', 'post'],
    ['share-drive-item', 'post'],
  ])('%s (%s) is denied even with every write flag on', (alias, method) => {
    expect(isToolAllowedByPolicy(alias, method, allOn)).toBe(false);
  });
});

describe('ADR-0005 — registered tools', () => {
  function register(graphRequest = vi.fn()) {
    const tools = new Map<string, { description: string; handler: (a: unknown) => unknown }>();
    const server = {
      tool: vi.fn((name: string, description: string, ...rest: unknown[]) => {
        tools.set(name, {
          description,
          handler: rest[rest.length - 1] as (a: unknown) => unknown,
        });
      }),
    };
    registerGraphTools(server, { graphRequest } as unknown as GraphClient);
    return tools;
  }

  it('registers every new tool under the default read-only policy', () => {
    const tools = register();
    for (const tool of NEW_TOOLS) {
      expect(tools.has(tool), tool).toBe(true);
    }
  });

  it('flags every new tool as returning untrusted content', () => {
    const tools = register();
    for (const tool of NEW_TOOLS) {
      expect(tools.get(tool)?.description, tool).toContain('<untrusted_content>');
    }
  });

  it.each([['list-outlook-contacts'], ['list-folder-files']])(
    '%s wraps the Graph response in <untrusted_content>',
    async (alias) => {
      const graphRequest = vi.fn().mockResolvedValue({
        content: [{ type: 'text', text: JSON.stringify({ value: [{ displayName: 'x' }] }) }],
      });
      const tools = register(graphRequest);
      const out = (await tools.get(alias)!.handler({
        driveId: 'd1',
        driveItemId: 'i1',
      })) as { content: Array<{ text: string }> };
      expect(out.content[0]!.text).toMatch(/^<untrusted_content>[\s\S]*<\/untrusted_content>$/);
    }
  );

  it('search-onedrive-files encodes q so it cannot leave the path segment', async () => {
    const graphRequest = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: JSON.stringify({ value: [] }) }],
    });
    const tools = register(graphRequest);
    await tools.get('search-onedrive-files')!.handler({
      driveId: 'd1',
      q: "x')/../../me/messages?a=b",
    });
    const [requestedPath] = graphRequest.mock.calls[0]!;
    expect(requestedPath).toContain('/drives/d1/search(');
    expect(requestedPath).not.toContain('/../');
    expect(requestedPath).not.toContain('?a=b');
    expect(requestedPath).toContain('%2F');
  });

  it('search-onedrive-files doubles single quotes inside the OData literal', async () => {
    const graphRequest = vi.fn().mockResolvedValue({
      content: [{ type: 'text', text: JSON.stringify({ value: [] }) }],
    });
    const tools = register(graphRequest);
    await tools.get('search-onedrive-files')!.handler({ driveId: 'd1', q: "l'année" });
    const [requestedPath] = graphRequest.mock.calls[0]!;
    expect(requestedPath).toContain("search(q='l''ann%C3%A9e')");
  });

  it('removes pre-authenticated download links before the response reaches the LLM', async () => {
    const graphRequest = vi.fn().mockResolvedValue({
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            value: [
              {
                name: 'budget.xlsx',
                '@microsoft.graph.downloadUrl': 'https://x.sharepoint.com/download?tempauth=abc',
                children: [
                  { '@content.downloadUrl': 'https://y.example/z' },
                  { '@Microsoft.Graph.DownloadUrl': 'https://w.example/z' },
                  { link: 'https://abc.files.1drv.com/y4m/file.docx' },
                ],
                thumbnails: [{ large: { url: 'https://t.example/thumb' } }],
                webUrl: 'https://other.example/x?tempauth=xyz',
              },
            ],
          }),
        },
      ],
    });
    const tools = register(graphRequest);
    const out = (await tools.get('list-folder-files')!.handler({
      driveId: 'd1',
      driveItemId: 'i1',
    })) as { content: Array<{ text: string }> };
    expect(out.content[0]!.text).toContain('budget.xlsx');
    expect(out.content[0]!.text).not.toContain('downloadUrl');
    expect(out.content[0]!.text).not.toContain('tempauth');
    expect(out.content[0]!.text).not.toContain('y.example');
    expect(out.content[0]!.text).not.toContain('t.example');
    expect(out.content[0]!.text).not.toContain('w.example');
    expect(out.content[0]!.text).not.toContain('1drv.com');
  });

  it.each([['.'], ['..']])('refuses %s as a path parameter (no segment climbing)', async (id) => {
    const graphRequest = vi.fn();
    const tools = register(graphRequest);
    const out = (await tools.get('get-drive-item')!.handler({
      driveId: 'd1',
      driveItemId: id,
    })) as { content: Array<{ text: string }> };
    expect(graphRequest).not.toHaveBeenCalled();
    expect(out.content[0]!.text).toContain('Invalid value for path parameter');
  });
});
