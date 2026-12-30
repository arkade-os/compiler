// Arkade Playground - Main Application
import * as contracts from './contracts.js';

// Projects: collections of related contracts
const projects = {
    layerzero: {
        name: 'LayerZero / USDT0',
        description: 'LayerZero pathway Endpoint + USDT0 OApp with receive/send invocation markers',
        files: {
            'endpoint.ark': contracts.endpoint,
            'oapp.ark': contracts.oapp,
            'receive_marker.ark': contracts.receive_marker,
            'send_marker.ark': contracts.send_marker,
        }
    },
    option: {
        name: 'Option',
        description: 'Cash-settled covered call and limited put. Settlement price is a three-median oracle TWAP',
        files: {
            'option_vault.ark': contracts.option_vault,
            'option_intent.ark': contracts.option_intent,
        }
    },
    bonds: {
        name: 'Bonds',
        description: 'Per-issuance collateral vault for a fixed-maturity bond, with repay, liquidate, auction, and roll paths',
        files: {
            'bond_mint.ark': contracts.bond_mint,
        }
    },
    constant_product: {
        name: 'Constant product',
        description: 'Shared BTC/quote pool. One standing swap, deposit, or exit per virtual transaction; the LP fee stays in the reserves',
        files: {
            'cp_math.ark': contracts.cp_math,
            'cp_pool.ark': contracts.cp_pool,
            'cp_swap.ark': contracts.cp_swap,
            'cp_deposit.ark': contracts.cp_deposit,
            'cp_exit.ark': contracts.cp_exit,
        }
    }
};

// Single file examples
const examples = {
    single_sig: { name: 'SingleSig', code: contracts.single_sig },
    htlc: { name: 'HTLC', code: contracts.htlc },
    escrow: { name: 'Escrow', code: contracts.escrow },
    swap: { name: 'NonInteractiveSwap', code: contracts.non_interactive_swap },
};

const examplePaths = {
    single_sig: 'single_sig/single_sig.ark',
    htlc: 'htlc/htlc.ark',
    escrow: 'escrow/escrow.ark',
    swap: 'non_interactive_swap/non_interactive_swap.ark',
};

const bundledExamples = Object.fromEntries(
    Object.entries(examples).map(([id, example]) => {
        if (!examplePaths[id]) throw new Error(`Missing path for bundled example '${id}'`);
        return [examplePaths[id], example.code];
    })
);

// Saved with each snapshot so a later load can tell edited entries from stale bundled copies.
const bundledSnapshot = JSON.parse(JSON.stringify({ projects, examples }));

// Global state
let editor = null;
// The active compiler module, `master` or the release version it was loaded as, and the first load.
let compiler = null;
let compilerName = null;
let compilerLoading = null;
// Counts requests for a compiler; only the latest one's compiler becomes active.
let compilerRequest = 0;
// Once set, compiler calls resolve before any edit can arrive, so their results are current.
let wasmReady = false;
let currentProject = null;
let currentFile = null;
let openTabs = [];
let fileContents = {}; // Cache of file contents for each open file
let expandedFolders = new Set(); // Track which folders are expanded
let lastCompiledSource = null; // Source that produced the current output
let workspace = 'source';
let studio = null;
let studioLoading = null;
let studioCompilerError = null;
let studioExplorerTimer;
let sourceReady = false;
let pendingStudioBundle = null;
let pendingStudioSource = null;

// ── localStorage persistence ──────────────────────────────────────
const STORAGE_KEY = 'arkade-playground';

function saveToStorage() {
    const data = {
        projects: {},
        examples: {},
        defaults: bundledSnapshot
    };
    for (const [id, proj] of Object.entries(projects)) {
        data.projects[id] = { name: proj.name, description: proj.description || '', files: proj.files };
    }
    for (const [id, ex] of Object.entries(examples)) {
        data.examples[id] = { name: ex.name, code: ex.code };
    }
    localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
    scheduleStudioExplorerRefresh();
}

function loadFromStorage() {
    try {
        const raw = localStorage.getItem(STORAGE_KEY);
        if (!raw) return;
        const data = JSON.parse(raw);
        // Snapshots without defaults cannot tell edits from stale copies, so their bundled
        // entries take the current sources and the original snapshot is kept aside.
        if (!data.defaults) localStorage.setItem(`${STORAGE_KEY}-legacy`, raw);
        const base = data.defaults || data;
        // Entries still equal to the bundled source they were saved with take the current one,
        // or are dropped when the bundle no longer has them. Legacy snapshots only refresh.
        if (data.projects) {
            for (const [id, proj] of Object.entries(data.projects)) {
                const was = base.projects?.[id]?.files || {};
                const now = bundledSnapshot.projects[id]?.files || {};
                for (const name of Object.keys(data.defaults ? { ...was, ...now } : now)) {
                    if (proj.files[name] !== was[name]) continue;
                    if (Object.hasOwn(now, name)) proj.files[name] = now[name];
                    else delete proj.files[name];
                }
                projects[id] = proj;
            }
        }
        if (data.examples) {
            for (const [id, ex] of Object.entries(data.examples)) {
                const now = bundledSnapshot.examples[id]?.code;
                if (ex.code === base.examples?.[id]?.code) {
                    if (now !== undefined) ex.code = now;
                    else if (data.defaults) continue;
                }
                examples[id] = ex;
            }
        }
        // Bundled entries the snapshot knew about but no longer holds were deleted by the user.
        for (const id of Object.keys(data.defaults?.projects || {})) if (!Object.hasOwn(data.projects || {}, id)) delete projects[id];
        for (const id of Object.keys(data.defaults?.examples || {})) if (!Object.hasOwn(data.examples || {}, id)) delete examples[id];
    } catch (e) {
        console.warn('Failed to load from localStorage:', e);
    }
}

// ── URL sharing ───────────────────────────────────────────────────

const MAX_SHARED_ENCODED_CHARS = 1024 * 1024;
const MAX_SHARED_DECODED_BYTES = 4 * 1024 * 1024;

async function compressCode(text) {
    const data = new TextEncoder().encode(text);
    if (data.length > MAX_SHARED_DECODED_BYTES) throw new Error('Shared source exceeds 4 MiB');
    const stream = new CompressionStream('deflate-raw');
    const writer = stream.writable.getWriter();
    writer.write(data);
    writer.close();
    const chunks = [];
    const reader = stream.readable.getReader();
    let result;
    while (!(result = await reader.read()).done) chunks.push(result.value);
    const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let i = 0;
    for (const c of chunks) { out.set(c, i); i += c.length; }
    let bin = '';
    for (let j = 0; j < out.length; j++) bin += String.fromCharCode(out[j]);
    const encoded = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    if (encoded.length > MAX_SHARED_ENCODED_CHARS) throw new Error('Encoded share link exceeds 1 MiB');
    return encoded;
}

async function decompressCode(b64url) {
    if (b64url.length > MAX_SHARED_ENCODED_CHARS) throw new Error('Encoded share link exceeds 1 MiB');
    const bin = atob(b64url.replace(/-/g, '+').replace(/_/g, '/'));
    const data = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) data[i] = bin.charCodeAt(i);
    const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    const chunks = [];
    let size = 0;
    try {
        let result;
        while (!(result = await reader.read()).done) {
            size += result.value.length;
            if (size > MAX_SHARED_DECODED_BYTES) {
                await reader.cancel();
                throw new Error('Shared source exceeds 4 MiB');
            }
            chunks.push(result.value);
        }
    } finally {
        reader.releaseLock();
    }
    const out = new Uint8Array(size);
    let i = 0;
    for (const c of chunks) { out.set(c, i); i += c.length; }
    return new TextDecoder().decode(out);
}

// A Shared folder is compiled under its id (`shared`, `shared_1`, …). Sharing
// that folder again prefixes every path with that id. Peel those prefixes so
// the same link keeps resolving to the original files.
function unwrapSharedPrefix(bundle) {
    const paths = Object.keys(bundle.files);
    if (paths.length === 0) return null;
    const prefix = paths[0].split('/')[0];
    if (!/^shared(?:_\d+)?$/.test(prefix)) return null;
    const root = `${prefix}/`;
    if (!bundle.entry.startsWith(root) || paths.some(path => !path.startsWith(root))) return null;
    const files = {};
    for (const [path, text] of Object.entries(bundle.files)) files[path.slice(root.length)] = text;
    const entry = bundle.entry.slice(root.length);
    if (!Object.hasOwn(files, entry) || !entry.endsWith('.ark')
        || entry.split('/').some(part => !part || part === '.' || part === '..')) return null;
    return { entry, files };
}

function sharedBundleCandidates(bundle) {
    const candidates = [];
    const seen = new Set();
    let current = bundle;
    while (current) {
        const mark = `${current.entry}\0${Object.keys(current.files).sort().join('\0')}`;
        if (seen.has(mark)) break;
        seen.add(mark);
        candidates.push(current);
        current = unwrapSharedPrefix(current);
    }
    return candidates;
}

function canonicalShareBundle(bundle) {
    const candidates = sharedBundleCandidates(bundle);
    return candidates[candidates.length - 1];
}

function workspaceIndex() {
    const files = {};
    const locations = {};
    for (const [id, project] of Object.entries(projects)) {
        for (const [name, source] of Object.entries(project.files)) {
            const path = `${id}/${name}`;
            files[path] = source;
            locations[path] = { project: id, file: name };
        }
    }
    for (const [id, example] of Object.entries(examples)) {
        const path = examplePaths[id] || `_examples/${id}.ark`;
        if (Object.hasOwn(files, path)) continue;
        files[path] = example.code;
        locations[path] = { example: id };
    }
    return { files, locations };
}

function workspaceLocation(bundle, index) {
    if (!index.locations[bundle.entry]) return null;
    for (const [path, text] of Object.entries(bundle.files)) {
        if (index.files[path] !== text) return null;
    }
    const loc = index.locations[bundle.entry];
    if (loc.example) return { example: loc.example };
    return { project: loc.project, file: loc.file };
}

function projectMatchingBundle(bundle) {
    const paths = Object.keys(bundle.files);
    for (const [id, project] of Object.entries(projects)) {
        const names = Object.keys(project.files);
        if (names.length !== paths.length || !Object.hasOwn(project.files, bundle.entry)) continue;
        if (paths.every(path => project.files[path] === bundle.files[path])) {
            return { project: id, file: bundle.entry };
        }
    }
    return null;
}

function resolveSharedBundle(bundle, name = 'Shared') {
    const candidates = sharedBundleCandidates(bundle);
    const index = workspaceIndex();
    for (let i = candidates.length - 1; i >= 0; i--) {
        const loc = workspaceLocation(candidates[i], index);
        if (loc) return loc;
    }
    for (let i = candidates.length - 1; i >= 0; i--) {
        const existing = projectMatchingBundle(candidates[i]);
        if (existing) return existing;
    }
    const installed = candidates[candidates.length - 1];
    const id = uniqueId('shared', projects);
    projects[id] = { name, description: '', files: { ...installed.files } };
    return { project: id, file: installed.entry, created: true };
}

function openSharedBundle(bundle, name) {
    const target = resolveSharedBundle(bundle, name);
    if (target.created) saveToStorage();
    if (target.example) selectExample(target.example);
    else selectProjectFile(target.project, target.file);
}

async function shareContract() {
    if (!editor || (!wasmReady && !await initCompiler())) return;
    // The link opens the contract under the compiler that compiles it here.
    const url = new URL(location.href);
    url.searchParams.set('compiler', compilerName);
    try {
        const { entry, files } = compilationSources();
        const { artifact, diagnostics } = await compiler.compile({ entry, files });
        if (artifact === null) {
            showErrors(diagnostics, entry);
            return;
        }
        url.hash = `project=${await compressCode(JSON.stringify(canonicalShareBundle(artifact.source)))}`;
    } catch (error) {
        showError(error.message);
        return;
    }
    await navigator.clipboard.writeText(url.href);
    const btn = document.getElementById('share-btn');
    const orig = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-check"></i>';
    setTimeout(() => { btn.innerHTML = orig; }, 2000);
}

async function loadFromUrl() {
    const isProject = location.hash.startsWith('#project=');
    if (!isProject && !location.hash.startsWith('#code=')) return null;
    try {
        const source = await decompressCode(location.hash.slice(isProject ? 9 : 6));
        if (!isProject) return { entry: 'main.ark', files: { 'main.ark': source } };
        return validateSourceBundle(JSON.parse(source));
    } catch (e) {
        console.warn('Failed to decode shared contract from URL:', e);
        return null;
    }
}

function validateSourceBundle(bundle) {
    if (!bundle || typeof bundle.entry !== 'string' || !bundle.files || Array.isArray(bundle.files)
        || typeof bundle.files !== 'object' || !Object.hasOwn(bundle.files, bundle.entry)
        || Object.entries(bundle.files).some(([path, text]) => typeof text !== 'string'
            || !path.endsWith('.ark') || /[<>"'&\\:\u0000-\u001f]/.test(path)
            || path.split('/').some(part => !part || part === '.' || part === '..'))) {
        throw new Error('Invalid shared source bundle');
    }
    return bundle;
}

// ── File management helpers ───────────────────────────────────────

function generateId(name) {
    return name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/(^_|_$)/g, '') || 'untitled';
}

function uniqueId(base, existing) {
    if (!(base in existing)) return base;
    let i = 1;
    while (`${base}_${i}` in existing) i++;
    return `${base}_${i}`;
}

function createFolder(name) {
    const id = uniqueId(generateId(name), projects);
    projects[id] = { name, description: '', files: {} };
    expandedFolders.add(id);
    saveToStorage();
    renderFileTree();
    return id;
}

function createFileInFolder(folderId, fileName) {
    if (!fileName.endsWith('.ark')) fileName += '.ark';
    const project = projects[folderId];
    if (!project) return;
    if (project.files[fileName]) return; // already exists
    const defaultCode = `// ${fileName}\n\ncontract MyContract(\n  pubkey user\n) {\n  function spend(signature userSig) {\n    require(checkSig(userSig, user));\n  }\n}\n`;
    project.files[fileName] = defaultCode;
    saveToStorage();
    selectProjectFile(folderId, fileName);
}

function createStandaloneFile(name) {
    if (!name.endsWith('.ark')) name += '.ark';
    const displayName = name.replace(/\.ark$/, '');
    const id = uniqueId(generateId(displayName), examples);
    const defaultCode = `// ${displayName} Contract\n\ncontract ${displayName}(\n  pubkey user\n) {\n  function spend(signature userSig) {\n    require(checkSig(userSig, user));\n  }\n}\n`;
    examples[id] = { name: displayName, code: defaultCode };
    expandedFolders.add('_examples');
    saveToStorage();
    selectExample(id);
}

function renameFolder(folderId, newName) {
    const project = projects[folderId];
    if (!project) return;
    project.name = newName;
    saveToStorage();
    renderFileTree();
}

function renameFileInFolder(folderId, oldName, newName) {
    if (!newName.endsWith('.ark')) newName += '.ark';
    const project = projects[folderId];
    if (!project || !project.files[oldName] || oldName === newName) return;
    if (project.files[newName]) return; // target exists

    project.files[newName] = project.files[oldName];
    delete project.files[oldName];

    // Update tabs and cache
    const oldTabId = `${folderId}:${oldName}`;
    const newTabId = `${folderId}:${newName}`;
    const tab = openTabs.find(t => t.id === oldTabId);
    if (tab) {
        tab.id = newTabId;
        tab.file = newName;
        tab.name = newName;
        if (fileContents[oldTabId] !== undefined) {
            fileContents[newTabId] = fileContents[oldTabId];
            delete fileContents[oldTabId];
        }
    }
    if (currentProject === folderId && currentFile === oldName) {
        currentFile = newName;
    }

    saveToStorage();
    updateFileTabs();
    renderFileTree();
    updateCurrentFileName(newName);
}

function renameExample(exampleId, newName) {
    const example = examples[exampleId];
    if (!example) return;
    example.name = newName;

    // Update tab display name
    const tab = openTabs.find(t => t.id === exampleId);
    if (tab) {
        tab.name = `${newName}.ark`;
    }
    if (currentProject === null && currentFile === exampleId) {
        updateCurrentFileName(`${newName}.ark`);
    }

    saveToStorage();
    updateFileTabs();
    renderFileTree();
}

function deleteFolder(folderId) {
    if (!projects[folderId]) return;
    // Close all tabs from this folder
    const tabsToClose = openTabs.filter(t => t.project === folderId).map(t => t.id);
    delete projects[folderId];
    for (const tabId of tabsToClose) {
        closeTab(tabId, true);
    }
    expandedFolders.delete(folderId);
    saveToStorage();
    renderFileTree();
}

function deleteFileInFolder(folderId, fileName) {
    const project = projects[folderId];
    if (!project || !project.files[fileName]) return;
    // The file goes first, so closing its tab can neither pick it as the default file nor save the editor back into it.
    delete project.files[fileName];
    closeTab(`${folderId}:${fileName}`, true);
    saveToStorage();
    renderFileTree();
}

function deleteExample(exampleId) {
    if (!examples[exampleId]) return;
    delete examples[exampleId];
    closeTab(exampleId, true);
    saveToStorage();
    renderFileTree();
}

function moveProjectFileToFolder(fromFolderId, fileName, toFolderId) {
    const fromProject = projects[fromFolderId];
    const toProject   = projects[toFolderId];
    if (!fromProject || !toProject) return;
    if (fromFolderId === toFolderId) return;
    if (!fromProject.files[fileName]) return;

    // Resolve name collision in destination
    const baseName  = fileName.replace(/\.ark$/, '');
    const destFiles = toProject.files;
    let   destName  = fileName;
    if (destName in destFiles) {
        let i = 2;
        while (`${baseName}_${i}.ark` in destFiles) i++;
        destName = `${baseName}_${i}.ark`;
    }

    // Read latest content (prefer in-memory cache to preserve unsaved edits)
    const oldTabId = `${fromFolderId}:${fileName}`;
    const content  = fileContents[oldTabId] !== undefined
                       ? fileContents[oldTabId]
                       : fromProject.files[fileName];

    // Mutate source data
    toProject.files[destName] = content;
    delete fromProject.files[fileName];

    // Remap open tab if present
    const newTabId = `${toFolderId}:${destName}`;
    const tab = openTabs.find(t => t.id === oldTabId);
    if (tab) {
        tab.id      = newTabId;
        tab.project = toFolderId;
        tab.file    = destName;
        tab.name    = destName;
        fileContents[newTabId] = content;
        delete fileContents[oldTabId];
    }

    // Patch active editor state
    if (currentProject === fromFolderId && currentFile === fileName) {
        currentProject = toFolderId;
        currentFile    = destName;
        updateCurrentFileName(destName);
    }

    expandedFolders.add(toFolderId);
    saveToStorage();
    updateFileTabs();
    renderFileTree();
}

function moveProjectFileToExamples(folderId, fileName) {
    const project = projects[folderId];
    if (!project || !project.files[fileName]) return;

    // Read latest content
    const oldTabId = `${folderId}:${fileName}`;
    const content  = fileContents[oldTabId] !== undefined
                       ? fileContents[oldTabId]
                       : project.files[fileName];

    // Derive example id
    const displayName = fileName.replace(/\.ark$/, '');
    const baseId      = generateId(displayName);
    const exampleId   = uniqueId(baseId, examples);

    // Mutate source data
    examples[exampleId] = { name: displayName, code: content };
    delete project.files[fileName];

    // Remap open tab if present
    const tab = openTabs.find(t => t.id === oldTabId);
    if (tab) {
        tab.id      = exampleId;
        tab.project = null;
        tab.file    = exampleId;
        tab.name    = `${displayName}.ark`;
        fileContents[exampleId] = content;
        delete fileContents[oldTabId];
    }

    // Patch active editor state
    if (currentProject === folderId && currentFile === fileName) {
        currentProject = null;
        currentFile    = exampleId;
        updateCurrentFileName(`${displayName}.ark`);
    }

    expandedFolders.add('_examples');
    saveToStorage();
    updateFileTabs();
    renderFileTree();
}

function moveExampleToFolder(exampleId, toFolderId) {
    const example   = examples[exampleId];
    const toProject = projects[toFolderId];
    if (!example || !toProject) return;

    // Read latest content
    const oldTabId = exampleId;
    const content  = fileContents[oldTabId] !== undefined
                       ? fileContents[oldTabId]
                       : example.code;

    // Resolve destination file name
    const baseName = example.name;
    let   destName = `${baseName}.ark`;
    if (destName in toProject.files) {
        let i = 2;
        while (`${baseName}_${i}.ark` in toProject.files) i++;
        destName = `${baseName}_${i}.ark`;
    }

    // Mutate source data
    toProject.files[destName] = content;
    delete examples[exampleId];

    // Remap open tab if present
    const newTabId = `${toFolderId}:${destName}`;
    const tab = openTabs.find(t => t.id === oldTabId);
    if (tab) {
        tab.id      = newTabId;
        tab.project = toFolderId;
        tab.file    = destName;
        tab.name    = destName;
        fileContents[newTabId] = content;
        delete fileContents[oldTabId];
    }

    // Patch active editor state
    if (currentProject === null && currentFile === exampleId) {
        currentProject = toFolderId;
        currentFile    = destName;
        updateCurrentFileName(destName);
    }

    expandedFolders.add(toFolderId);
    saveToStorage();
    updateFileTabs();
    renderFileTree();
}

// ── Context menu ──────────────────────────────────────────────────

let contextMenuTarget = null;

function showContextMenu(e, items) {
    e.preventDefault();
    const menu = document.getElementById('context-menu');
    let html = '';
    for (const item of items) {
        if (item.separator) {
            html += '<div class="context-menu-separator"></div>';
        } else {
            const cls = item.danger ? 'context-menu-item danger' : 'context-menu-item';
            html += `<div class="${cls}" data-action="${item.action}">
                <i class="fas ${item.icon}"></i> ${item.label}
            </div>`;
        }
    }
    menu.innerHTML = html;

    // Position
    menu.style.left = `${e.clientX}px`;
    menu.style.top = `${e.clientY}px`;
    menu.classList.add('visible');

    // Ensure menu stays within viewport
    requestAnimationFrame(() => {
        const rect = menu.getBoundingClientRect();
        if (rect.right > window.innerWidth) {
            menu.style.left = `${window.innerWidth - rect.width - 4}px`;
        }
        if (rect.bottom > window.innerHeight) {
            menu.style.top = `${window.innerHeight - rect.height - 4}px`;
        }
    });

    // Action handlers
    menu.querySelectorAll('.context-menu-item').forEach(el => {
        el.addEventListener('click', () => {
            hideContextMenu();
            handleContextAction(el.dataset.action);
        });
    });
}

function hideContextMenu() {
    document.getElementById('context-menu').classList.remove('visible');
}

function handleContextAction(action) {
    const t = contextMenuTarget;
    contextMenuTarget = null;
    if (!t) return;

    switch (action) {
        case 'new-file-in-folder':
            promptNewFileInFolder(t.folderId);
            break;
        case 'rename-folder':
            startInlineRename('folder', t.folderId);
            break;
        case 'delete-folder':
            if (confirm(`Delete folder "${projects[t.folderId]?.name}" and all its files?`)) {
                deleteFolder(t.folderId);
            }
            break;
        case 'rename-file':
            if (t.folderId) {
                startInlineRename('project-file', t.folderId, t.fileName);
            } else {
                startInlineRename('example', t.exampleId);
            }
            break;
        case 'delete-file':
            if (t.folderId) {
                if (confirm(`Delete "${t.fileName}"?`)) {
                    deleteFileInFolder(t.folderId, t.fileName);
                }
            } else {
                if (confirm(`Delete "${examples[t.exampleId]?.name}.ark"?`)) {
                    deleteExample(t.exampleId);
                }
            }
            break;
        case 'new-file':
            promptNewStandaloneFile();
            break;
        case 'new-folder':
            promptNewFolder();
            break;
    }
}

// ── Inline rename ─────────────────────────────────────────────────

function startInlineRename(type, id, fileName) {
    renderFileTree(); // reset any existing rename inputs
    let el;

    if (type === 'folder') {
        el = document.querySelector(`.tree-folder[data-folder="${id}"]`);
        if (!el) return;
        const currentName = projects[id]?.name || id;
        const input = document.createElement('input');
        input.className = 'tree-rename-input';
        input.value = currentName;
        el.textContent = '';
        el.appendChild(input);
        input.focus();
        input.select();
        const commit = () => {
            const val = input.value.trim();
            if (val && val !== currentName) renameFolder(id, val);
            else renderFileTree();
        };
        input.addEventListener('blur', commit);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); input.blur(); }
            if (e.key === 'Escape') { input.value = currentName; input.blur(); }
        });
    } else if (type === 'project-file') {
        el = document.querySelector(`.tree-item[data-project="${id}"][data-file="${fileName}"]`);
        if (!el) return;
        const input = document.createElement('input');
        input.className = 'tree-rename-input';
        input.value = fileName;
        el.textContent = '';
        el.appendChild(input);
        input.focus();
        input.select();
        const commit = () => {
            let val = input.value.trim();
            if (val && val !== fileName) renameFileInFolder(id, fileName, val);
            else renderFileTree();
        };
        input.addEventListener('blur', commit);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); input.blur(); }
            if (e.key === 'Escape') { input.value = fileName; input.blur(); }
        });
    } else if (type === 'example') {
        el = document.querySelector(`.tree-item[data-example="${id}"]`);
        if (!el) return;
        const currentName = examples[id]?.name || id;
        const input = document.createElement('input');
        input.className = 'tree-rename-input';
        input.value = currentName;
        el.textContent = '';
        el.appendChild(input);
        input.focus();
        input.select();
        const commit = () => {
            const val = input.value.trim();
            if (val && val !== currentName) renameExample(id, val);
            else renderFileTree();
        };
        input.addEventListener('blur', commit);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); input.blur(); }
            if (e.key === 'Escape') { input.value = currentName; input.blur(); }
        });
    }
}

// ── Prompt dialogs for new items ──────────────────────────────────

function promptNewFolder() {
    const name = prompt('New folder name:');
    if (name && name.trim()) createFolder(name.trim());
}

function promptNewFileInFolder(folderId) {
    const name = prompt('New file name (e.g. contract.ark):');
    if (name && name.trim()) createFileInFolder(folderId, name.trim());
}

function promptNewStandaloneFile() {
    const name = prompt('New file name (e.g. MyContract.ark):');
    if (name && name.trim()) createStandaloneFile(name.trim());
}

// `master` or an exact version such as `0.1.0`, else null, so no other value reaches import().
function compilerChoice(value) {
    return value === 'master' || /^\d+\.\d+\.\d+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/.test(value) ? value : null;
}

// master is the build bundled with this page; a version is that npm release.
function compilerUrl(choice) {
    return choice === 'master'
        ? './pkg/browser/index.js'
        : `https://cdn.jsdelivr.net/npm/@arkade-os/compiler@${choice}/dist/browser/index.js`;
}

function studioCompilerSettings() {
    if (!compilerName) return null;
    return {
        url: new URL(compilerUrl(compilerName), document.baseURI).href,
        optimize: document.getElementById('optimize-toggle').checked,
    };
}

function syncStudioCompiler() {
    studio?.updateCompiler(studioCompilerSettings(), studioCompilerError);
}

function refreshStudioExplorer() {
    clearTimeout(studioExplorerTimer);
    studio?.refreshExplorer?.();
}

function scheduleStudioExplorerRefresh() {
    if (!studio) return;
    clearTimeout(studioExplorerTimer);
    studioExplorerTimer = setTimeout(refreshStudioExplorer, 160);
}

function installStudioProject(bundle) {
    saveCurrentFile();
    openSharedBundle(bundle, 'Studio');
    void doCompile();
}

// Throws on a bundle the editor cannot open. Studio catches that and shows the message.
function openStudioProject(bundle) {
    validateSourceBundle(bundle);
    setWorkspace('source');
    if (sourceReady) installStudioProject(bundle);
    else pendingStudioBundle = bundle;
}

// Adds files to the project `name` for Studio's examples, keeping the user's own edits to them.
function addStudioSources(name, files) {
    const id = generateId(name);
    const project = projects[id] ?? (projects[id] = { name, description: '', files: {} });
    for (const [file, source] of Object.entries(files)) {
        if (!Object.hasOwn(project.files, file)) project.files[file] = source;
    }
    saveToStorage();
    renderFileTree();
    return id;
}

function explorerSources() {
    const { entry, files } = sourceFiles();
    return { entry, files, entries: Object.keys(workspaceIndex().locations).sort() };
}

function openEditorInStudio() {
    if (!sourceReady) return;
    saveCurrentFile();
    const source = { entry: currentSourceEntry() };
    setWorkspace('studio');
    if (studio) studio.openSource(source);
    else pendingStudioSource = source;
}

function loadStudio() {
    if (studio || studioLoading) return;
    const message = document.getElementById('studio-message');
    message.hidden = false;
    message.textContent = 'Loading Studio…';
    studioLoading = import('./studio/studio.js').then(({ mountStudio }) => {
        if (workspace !== 'studio') return;
        studio = mountStudio(document.getElementById('studio-host'), {
            compiler: studioCompilerSettings(),
            openInEditor: openStudioProject,
            addSources: addStudioSources,
            explorerSources,
            revealSource(path, line) {
                if (!sourceReady || (currentSourceEntry() !== path && !openSourcePath(path))) return false;
                setWorkspace('source');
                if (line) {
                    editor.setPosition({ lineNumber: line, column: 1 });
                    editor.revealLineInCenter(line);
                }
                editor.focus();
                return true;
            },
        });
        if (studioCompilerError) syncStudioCompiler();
        if (pendingStudioSource) {
            studio.openSource(pendingStudioSource);
            pendingStudioSource = null;
        }
        message.hidden = true;
    }).catch(error => {
        message.textContent = `Could not load Studio. ${error.message}`;
    }).finally(() => { studioLoading = null; });
}

function setWorkspace(view, updateUrl = true) {
    workspace = view;
    const source = view === 'source';
    document.getElementById('source-workspace').hidden = !source;
    document.getElementById('studio-workspace').hidden = source;
    for (const control of document.querySelectorAll('[data-source-only]')) control.hidden = !source;
    for (const tab of document.querySelectorAll('[data-workspace]')) {
        const active = tab.dataset.workspace === view;
        tab.setAttribute('aria-selected', String(active));
        tab.tabIndex = active ? 0 : -1;
    }
    if (updateUrl) {
        const url = new URL(location.href);
        if (source) url.searchParams.delete('view');
        else url.searchParams.set('view', 'studio');
        history.replaceState(null, '', url);
    }
    if (source) editor?.layout();
    else if (studio) refreshStudioExplorer();
    else loadStudio();
}

function initWorkspaces() {
    document.getElementById('open-in-studio-btn').addEventListener('click', openEditorInStudio);
    const tabs = [...document.querySelectorAll('[data-workspace]')];
    for (const [index, tab] of tabs.entries()) {
        tab.addEventListener('click', () => setWorkspace(tab.dataset.workspace));
        tab.addEventListener('keydown', event => {
            const target = { ArrowLeft: 1 - index, ArrowRight: 1 - index, Home: 0, End: 1 }[event.key];
            if (target === undefined) return;
            event.preventDefault();
            setWorkspace(tabs[target].dataset.workspace);
            tabs[target].focus();
        });
    }
    const view = new URLSearchParams(location.search).get('view');
    setWorkspace(view === 'studio' ? 'studio' : 'source', false);
}

// Production hosts start on the latest npm release.
const PRODUCTION_HOSTS = new Set(['arkade.run', 'arkade-os.github.io']);
const PREVIEW_DOMAIN = 'arkade.run';
const WORKER = 'compiler';

// Production is the apex and the Worker's own workers.dev host. A preview name is never production,
// including a preview named master.
function productionHost(hostname) {
    if (PRODUCTION_HOSTS.has(hostname)) return true;
    const workersDev = hostname.match(/^(.+)\.[^.]+\.workers\.dev$/);
    return workersDev?.[1] === WORKER;
}

function previewName(hostname) {
    if (hostname.endsWith(`.${PREVIEW_DOMAIN}`)) {
        const name = hostname.slice(0, -(PREVIEW_DOMAIN.length + 1));
        return name.includes('.') ? null : name;
    }
    const workersDev = hostname.match(/^(.+)\.[^.]+\.workers\.dev$/);
    if (!workersDev) return null;
    const suffix = `-${WORKER}`;
    const name = workersDev[1];
    return name.endsWith(suffix) && name.length > suffix.length ? name.slice(0, -suffix.length) : null;
}

// The bundled build's name where the page is served: `master` in production, the preview name on
// `<preview>.arkade.run` or `<preview>-compiler.<account>.workers.dev`, and `local` elsewhere.
function bundledBuild({ hostname }) {
    if (productionHost(hostname)) return 'master';
    const preview = previewName(hostname);
    if (!preview) return 'local';
    return preview === 'master' ? 'preview' : preview;
}

// The latest and the stable npm releases; none when jsDelivr does not answer.
async function compilerReleases() {
    try {
        const response = await fetch('https://data.jsdelivr.com/v1/packages/npm/@arkade-os/compiler', { signal: AbortSignal.timeout(10000) });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const { tags, versions } = await response.json();
        const stable = versions.map(release => release.version).filter(version => /^\d+\.\d+\.\d+$/.test(version));
        return { latest: tags.latest, stable };
    } catch (err) {
        console.warn('Failed to list compiler releases:', err);
        return { latest: null, stable: [] };
    }
}

// List the bundled build, the `stable` releases, the active compiler and `selected`, which is selected.
function listCompilers(stable, selected) {
    const names = [...new Set(['master', ...stable, compilerName, selected].filter(Boolean))];
    document.getElementById('compiler-select').replaceChildren(
        ...names.map(name => new Option(name === 'master' ? bundledBuild(location) : name, name, false, name === selected)));
}

// The compiler module `choice` names; rejects when it lacks an export the page calls.
async function importCompiler(choice) {
    const module = await import(compilerUrl(choice));
    // ponytail: only missing exports are detected; an export whose arguments or result changed
    // fails or misrenders at its call. A minimum release per export would catch that once one changes.
    const missing = ['compile', 'check', 'symbolAt', 'completionsAt', 'version'].filter(name => typeof module[name] !== 'function');
    if (missing.length) throw new Error(`compiler ${choice} has no ${missing.join(', ')}`);
    return module;
}

// Start the compiler `choice` names and make it the active one while `request` is the latest
// request; true once active. A failure keeps the active one.
async function useCompiler(choice, request) {
    const module = await importCompiler(choice);
    const ver = await module.version();
    // A release without builtinDocs has no builtins to highlight or document.
    const docs = module.builtinDocs ? await module.builtinDocs() : { functions: {}, members: {} };
    if (request !== compilerRequest) return false;
    compiler = module;
    compilerName = choice;
    wasmReady = true;
    studioCompilerError = null;
    // The builtins come from the compiler, so the tokenizer is set again to highlight them.
    window.arkadeUseDocs(docs);
    if (editor) monaco.languages.setMonarchTokensProvider('arkade', window.arkadeMonarch);
    // The bundled build reports the last release's version, so it is named instead.
    const label = choice === 'master' ? bundledBuild(location) : `v${ver}`;
    document.getElementById('compiler-version').textContent = label;
    document.getElementById('footer-version').textContent = label;
    document.getElementById('compiler-select').value = choice;
    syncStudioCompiler();
    lint();
    return true;
}

// Start the compiler `?compiler=` names, else the build bundled with this page. Production and
// every preview therefore match the commit that built them. Published releases stay in the picker.
// The bundled build and the latest release then start in the background, so picking either is instant.
async function loadCompiler() {
    const request = ++compilerRequest;
    const requested = compilerChoice(new URLSearchParams(location.search).get('compiler'));
    const releases = compilerReleases();
    const choice = requested ?? 'master';
    listCompilers([], choice);
    releases.then(({ stable }) => listCompilers(stable, document.getElementById('compiler-select').value));
    try {
        await useCompiler(choice, request);
    } catch (err) {
        if (request !== compilerRequest) return;
        throw err;
    } finally {
        releases.then(({ latest: release }) => {
            for (const name of ['master', compilerChoice(release)]) {
                if (name) importCompiler(name).then(module => module.version()).catch(() => {});
            }
        });
    }
}

// Load the compiler once for every caller waiting on it; true once it is ready. The next call
// after a failure loads again, though a browser keeps a failed import until the page reloads.
async function initCompiler() {
    try {
        await (compilerLoading ??= loadCompiler().catch(err => { compilerLoading = null; throw err; }));
    } catch (err) {
        console.error('Failed to initialize compiler:', err);
        studioCompilerError = `Failed to load compiler: ${err.message}. Pick another compiler or reload the page.`;
        syncStudioCompiler();
        showError(studioCompilerError);
    }
    return wasmReady;
}

// Render file tree
function renderFileTree() {
    const container = document.getElementById('file-tree');
    let html = '';

    // Examples folder (contains project sub-folders + standalone examples)
    const examplesExpanded = expandedFolders.has('_examples');
    html += `<div class="tree-folder" data-folder="_examples">
        <i class="fas ${examplesExpanded ? 'fa-chevron-down' : 'fa-chevron-right'}"></i>
        <i class="fas fa-folder${examplesExpanded ? '-open' : ''}"></i>
        Examples
    </div>`;
    html += `<div class="tree-folder-content ${examplesExpanded ? 'expanded' : ''}" data-folder="_examples">`;

    // Project sub-folders nested inside Examples
    for (const [id, project] of Object.entries(projects)) {
        const isExpanded = expandedFolders.has(id);
        html += `<div class="tree-folder" data-folder="${id}">
            <i class="fas ${isExpanded ? 'fa-chevron-down' : 'fa-chevron-right'}"></i>
            <i class="fas fa-folder${isExpanded ? '-open' : ''}"></i>
            ${project.name}
        </div>`;
        html += `<div class="tree-folder-content ${isExpanded ? 'expanded' : ''}" data-folder="${id}">`;
        for (const fileName of Object.keys(project.files)) {
            const isActive = currentProject === id && currentFile === fileName;
            html += `<div class="tree-item ${isActive ? 'active' : ''}" data-project="${id}" data-file="${fileName}" draggable="true">
                <i class="fas fa-file-code"></i>
                ${fileName}
            </div>`;
        }
        html += '</div>';
    }

    // Standalone examples
    for (const [id, example] of Object.entries(examples)) {
        const isActive = currentProject === null && currentFile === id;
        html += `<div class="tree-item ${isActive ? 'active' : ''}" data-example="${id}" draggable="true">
            <i class="fas fa-file-code"></i>
            ${example.name}.ark
        </div>`;
    }
    html += '</div>';

    container.innerHTML = html;

    // Add click handlers for folders
    container.querySelectorAll('.tree-folder').forEach(folder => {
        folder.addEventListener('click', () => {
            const folderId = folder.dataset.folder;
            toggleFolder(folderId);
        });
        // Right-click context menu for folders
        folder.addEventListener('contextmenu', (e) => {
            e.stopPropagation();
            const folderId = folder.dataset.folder;
            if (folderId === '_examples') {
                contextMenuTarget = { type: 'examples-folder' };
                showContextMenu(e, [
                    { action: 'new-file', icon: 'fa-file-circle-plus', label: 'New File' }
                ]);
            } else {
                contextMenuTarget = { type: 'folder', folderId };
                showContextMenu(e, [
                    { action: 'new-file-in-folder', icon: 'fa-file-circle-plus', label: 'New File' },
                    { separator: true },
                    { action: 'rename-folder', icon: 'fa-pen', label: 'Rename' },
                    { action: 'delete-folder', icon: 'fa-trash', label: 'Delete', danger: true }
                ]);
            }
        });
        // Drag-and-drop: folder header as drop target
        folder.addEventListener('dragover', (e) => {
            if (!e.dataTransfer.types.includes('text/plain')) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';
            folder.classList.add('drag-over');
        });
        folder.addEventListener('dragleave', (e) => {
            if (folder.contains(e.relatedTarget)) return;
            folder.classList.remove('drag-over');
        });
        folder.addEventListener('drop', (e) => {
            e.preventDefault();
            e.stopPropagation();
            folder.classList.remove('drag-over');
            const raw = e.dataTransfer.getData('text/plain');
            if (!raw) return;
            const targetFolderId = folder.dataset.folder;
            const parts = raw.split('|');
            if (parts[0] === 'project-file') {
                const fromFolderId = parts[1];
                const fileName     = parts[2];
                if (targetFolderId === '_examples') {
                    moveProjectFileToExamples(fromFolderId, fileName);
                } else {
                    moveProjectFileToFolder(fromFolderId, fileName, targetFolderId);
                }
            } else if (parts[0] === 'example') {
                if (targetFolderId === '_examples') return;
                moveExampleToFolder(parts[1], targetFolderId);
            }
        });
    });

    // Drag-and-drop: folder content area as drop target
    container.querySelectorAll('.tree-folder-content').forEach(content => {
        const folderId = content.dataset.folder;
        content.addEventListener('dragover', (e) => {
            if (!e.dataTransfer.types.includes('text/plain')) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';
            content.classList.add('drag-over');
        });
        content.addEventListener('dragleave', (e) => {
            if (content.contains(e.relatedTarget)) return;
            content.classList.remove('drag-over');
        });
        content.addEventListener('drop', (e) => {
            e.preventDefault();
            e.stopPropagation();
            content.classList.remove('drag-over');
            const raw = e.dataTransfer.getData('text/plain');
            if (!raw) return;
            const parts = raw.split('|');
            if (parts[0] === 'project-file') {
                const fromFolderId = parts[1];
                const fileName     = parts[2];
                if (folderId === '_examples') {
                    moveProjectFileToExamples(fromFolderId, fileName);
                } else {
                    moveProjectFileToFolder(fromFolderId, fileName, folderId);
                }
            } else if (parts[0] === 'example') {
                if (folderId === '_examples') return;
                moveExampleToFolder(parts[1], folderId);
            }
        });
    });

    container.querySelectorAll('.tree-item[data-project]').forEach(item => {
        item.addEventListener('click', (e) => {
            e.stopPropagation();
            selectProjectFile(item.dataset.project, item.dataset.file);
        });
        // Right-click context menu for project files
        item.addEventListener('contextmenu', (e) => {
            e.stopPropagation();
            contextMenuTarget = { type: 'project-file', folderId: item.dataset.project, fileName: item.dataset.file };
            showContextMenu(e, [
                { action: 'rename-file', icon: 'fa-pen', label: 'Rename' },
                { action: 'delete-file', icon: 'fa-trash', label: 'Delete', danger: true }
            ]);
        });
        // Drag-and-drop: project file as drag source
        item.addEventListener('dragstart', (e) => {
            e.stopPropagation();
            e.dataTransfer.setData('text/plain', `project-file|${item.dataset.project}|${item.dataset.file}`);
            e.dataTransfer.effectAllowed = 'move';
            item.classList.add('dragging');
        });
        item.addEventListener('dragend', () => {
            item.classList.remove('dragging');
            container.querySelectorAll('.drag-over').forEach(el => el.classList.remove('drag-over'));
        });
    });

    container.querySelectorAll('.tree-item[data-example]').forEach(item => {
        item.addEventListener('click', (e) => {
            e.stopPropagation();
            selectExample(item.dataset.example);
        });
        // Right-click context menu for example files
        item.addEventListener('contextmenu', (e) => {
            e.stopPropagation();
            contextMenuTarget = { type: 'example', exampleId: item.dataset.example };
            showContextMenu(e, [
                { action: 'rename-file', icon: 'fa-pen', label: 'Rename' },
                { action: 'delete-file', icon: 'fa-trash', label: 'Delete', danger: true }
            ]);
        });
        // Drag-and-drop: example as drag source
        item.addEventListener('dragstart', (e) => {
            e.stopPropagation();
            e.dataTransfer.setData('text/plain', `example|${item.dataset.example}`);
            e.dataTransfer.effectAllowed = 'move';
            item.classList.add('dragging');
        });
        item.addEventListener('dragend', () => {
            item.classList.remove('dragging');
            container.querySelectorAll('.drag-over').forEach(el => el.classList.remove('drag-over'));
        });
    });
}

// Toggle folder expansion
function toggleFolder(folderId) {
    if (expandedFolders.has(folderId)) {
        expandedFolders.delete(folderId);
    } else {
        expandedFolders.add(folderId);
    }
    renderFileTree();
}

// Select a file from a project
function selectProjectFile(projectId, fileName) {
    // Save current file content
    saveCurrentFile();

    // Expand the folder
    expandedFolders.add(projectId);

    currentProject = projectId;
    currentFile = fileName;

    const project = projects[projectId];
    const code = project.files[fileName];

    // Update open tabs
    const tabId = `${projectId}:${fileName}`;
    if (!openTabs.find(t => t.id === tabId)) {
        openTabs.push({ id: tabId, project: projectId, file: fileName, name: fileName });
    }
    fileContents[tabId] = code;

    if (editor) {
        editor.setValue(code);
    }

    updateFileTabs();
    renderFileTree();
    updateCurrentFileName(fileName);
    lastCompiledSource = null;
    markDirty();
}

// Open the playground file `sourceFiles()` names `path`; false when there is none.
function openSourcePath(path) {
    const location = workspaceIndex().locations[path];
    if (location?.example) selectExample(location.example);
    else if (location) selectProjectFile(location.project, location.file);
    return Boolean(location);
}

function selectDefaultFile() {
    const example = examples.single_sig ? 'single_sig' : Object.keys(examples)[0];
    if (example) {
        selectExample(example);
        return;
    }
    const entry = Object.keys(workspaceIndex().locations)[0];
    if (entry && openSourcePath(entry)) return;
    currentProject = null;
    currentFile = null;
    editor?.setValue('');
    const label = document.getElementById('current-file');
    if (label) label.textContent = 'No file open';
    updateFileTabs();
    renderFileTree();
}

// Keep `source` as the text of the playground file `sourceFiles()` names `path`, one the editor
// does not show.
function storeSourcePath(path, source) {
    const { files, locations } = workspaceIndex();
    const location = locations[path];
    if (!location || files[path] === source) return;
    if (location.example) examples[location.example].code = source;
    else projects[location.project].files[location.file] = source;
    const tabId = location.example || `${location.project}:${location.file}`;
    if (Object.hasOwn(fileContents, tabId)) fileContents[tabId] = source;
    saveToStorage();
    lastCompiledSource = null;
    markDirty();
}

// Select a single-file example
function selectExample(exampleId) {
    // Save current file content
    saveCurrentFile();

    // Expand the examples folder
    expandedFolders.add('_examples');

    currentProject = null;
    currentFile = exampleId;

    const example = examples[exampleId];

    // Update open tabs
    const tabId = exampleId;
    if (!openTabs.find(t => t.id === tabId)) {
        openTabs.push({ id: tabId, project: null, file: exampleId, name: `${example.name}.ark` });
    }
    fileContents[tabId] = example.code;

    if (editor) {
        editor.setValue(example.code);
    }

    updateFileTabs();
    renderFileTree();
    updateCurrentFileName(`${example.name}.ark`);
    lastCompiledSource = null;
    markDirty();
}

// Save current file content to cache and source data
function saveCurrentFile() {
    if (!editor) return;

    let tabId;
    if (currentProject) {
        tabId = `${currentProject}:${currentFile}`;
    } else if (currentFile) {
        tabId = currentFile;
    }

    if (tabId) {
        const content = editor.getValue();
        fileContents[tabId] = content;

        // Persist back to source data
        if (currentProject && projects[currentProject]) {
            projects[currentProject].files[currentFile] = content;
        } else if (currentFile && examples[currentFile]) {
            examples[currentFile].code = content;
        }
        saveToStorage();
    }
}

// Update file tabs UI
function updateFileTabs() {
    const container = document.getElementById('file-tabs');
    if (openTabs.length === 0) {
        container.innerHTML = '';
        return;
    }

    let activeTabId;
    if (currentProject) {
        activeTabId = `${currentProject}:${currentFile}`;
    } else {
        activeTabId = currentFile;
    }

    let html = '';
    for (const tab of openTabs) {
        const isActive = tab.id === activeTabId;
        html += `<span class="file-tab ${isActive ? 'active' : ''}" data-tab="${tab.id}">
            <i class="fas fa-file-code"></i>
            <span class="tab-name">${tab.name}</span>
            <i class="fas fa-times tab-close" data-tab="${tab.id}"></i>
        </span>`;
    }
    container.innerHTML = html;

    // Add click handlers for tabs
    container.querySelectorAll('.file-tab').forEach(tabEl => {
        tabEl.addEventListener('click', (e) => {
            if (e.target.classList.contains('tab-close')) {
                closeTab(tabEl.dataset.tab);
            } else {
                switchToTab(tabEl.dataset.tab);
            }
        });
    });
}

// Switch to a tab
function switchToTab(tabId) {
    saveCurrentFile();

    const tab = openTabs.find(t => t.id === tabId);
    if (!tab) return;

    currentProject = tab.project;
    currentFile = tab.file;

    const content = fileContents[tabId];
    if (content !== undefined && editor) {
        editor.setValue(content);
    }

    updateFileTabs();
    renderFileTree();
    updateCurrentFileName(tab.name);
    lastCompiledSource = null;
    markDirty();
}

// Close a tab
function closeTab(tabId, deleted = false) {
    const idx = openTabs.findIndex(t => t.id === tabId);
    if (idx === -1) return;

    openTabs.splice(idx, 1);
    delete fileContents[tabId];

    // If closing active tab, switch to another
    const activeTabId = currentProject ? `${currentProject}:${currentFile}` : currentFile;
    if (tabId === activeTabId) {
        if (deleted) currentProject = currentFile = null;
        if (openTabs.length > 0) {
            const newTab = openTabs[Math.min(idx, openTabs.length - 1)];
            switchToTab(newTab.id);
            return;
        } else {
            // No tabs left, load default
            selectDefaultFile();
            return;
        }
    }

    updateFileTabs();
}

// Update current file name display
function updateCurrentFileName(name) {
    document.getElementById('current-file').textContent = currentProject
        ? `${currentProject}/${name}` : examplePaths[currentFile] || `_examples/${currentFile}.ark`;
}

// Initialize Monaco Editor
function initMonaco() {
    if (typeof require !== 'function') {
        showError('Could not load the source editor. Reload the page to try again.');
        return;
    }
    require.config({
        paths: {
            'vs': 'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.57.0/min/vs'
        }
    });

    require(['vs/editor/editor.main'], function() {
        // Register Arkade language
        monaco.languages.register({ id: 'arkade' });

        // Set tokenizer (Monarch definition)
        monaco.languages.setMonarchTokensProvider('arkade', window.arkadeMonarch);

        // Set language configuration
        monaco.languages.setLanguageConfiguration('arkade', window.arkadeLanguageConfig);

        // Register completions
        monaco.languages.registerCompletionItemProvider('arkade', {
            triggerCharacters: ['.'],
            provideCompletionItems: async (model, position) => {
                const word = model.getWordUntilPosition(position);
                const insert = {
                    startLineNumber: position.lineNumber,
                    startColumn: word.startColumn,
                    endLineNumber: position.lineNumber,
                    endColumn: position.column
                };
                // Replace (the editor default) overwrites the rest of the word; Shift+Enter inserts instead.
                const range = { insert, replace: { ...insert, endColumn: model.getWordAtPosition(position)?.endColumn ?? position.column } };
                const before = model.getLineContent(position.lineNumber).slice(0, word.startColumn - 1);
                // A peek at another file shows its own text, so only the editor's file has names.
                const table = model === editor.getModel() ? await symbolTable(position.lineNumber) : null;
                const suggestions = window.arkadeComplete(before, table).map(item => ({
                    label: item.label,
                    kind: monaco.languages.CompletionItemKind[item.kind] || monaco.languages.CompletionItemKind.Text,
                    insertText: item.insertText,
                    insertTextRules: item.snippet ? monaco.languages.CompletionItemInsertTextRule.InsertAsSnippet : undefined,
                    detail: item.detail || '',
                    documentation: item.documentation,
                    range
                }));
                return { suggestions };
            }
        });

        registerSymbolProviders();

        // Define theme
        monaco.editor.defineTheme('arkade-dark', window.arkadeTheme);

        // Create editor
        editor = monaco.editor.create(document.getElementById('editor'), {
            value: workspaceIndex().files[currentSourceEntry()] ?? '',
            language: 'arkade',
            theme: 'arkade-dark',
            automaticLayout: true,
            minimap: { enabled: false },
            fontFamily: '"Geist Mono", ui-monospace, monospace',
            fontSize: 14,
            lineNumbers: 'on',
            renderLineHighlight: 'all',
            scrollBeyondLastLine: false,
            wordWrap: 'on',
            tabSize: 2,
            insertSpaces: true,
            folding: true,
            bracketPairColorization: { enabled: true },
            suggest: { insertMode: 'replace' }
        });

        // Keyboard shortcut: Ctrl+Enter to compile
        editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, () => {
            doCompile();
        });

        editor.onDidChangeCursorPosition(({ position }) => {
            markRuns(innermostRuns(sourceRuns(), position.lineNumber, position.column), 'cursor');
        });

        // Mark dirty on change — no auto-compile
        editor.onDidChangeModelContent(() => {
            if (editor.getValue() !== lastCompiledSource) {
                markDirty();
            }
            lint();
            scheduleStudioExplorerRefresh();
        });

        // Load shared contract from URL hash if present
        window._urlCodePromise.then(bundle => {
            if (bundle) {
                openSharedBundle(bundle);
                history.replaceState(null, '', location.pathname + location.search);
            }
            sourceReady = true;
            document.getElementById('open-in-studio-btn').disabled = false;
            if (pendingStudioBundle) {
                const generated = pendingStudioBundle;
                pendingStudioBundle = null;
                installStudioProject(generated);
            }
            scheduleStudioExplorerRefresh();
        });

        markDirty();
        if (wasmReady) lint();
    });
}

// Mark the editor as having uncompiled changes
function markDirty() {
    const btn = document.getElementById('compile-btn');
    // Re-trigger animation by removing and re-adding the class
    btn.classList.remove('compiled', 'needs-compile');
    void btn.offsetWidth; // reflow to restart animation
    btn.classList.add('needs-compile');

    const statusEl = document.getElementById('compile-status');
    statusEl.textContent = '';
    statusEl.className = 'compile-status';
}

// Mark the editor as up-to-date with compiled output
function markCompiled() {
    const btn = document.getElementById('compile-btn');
    btn.classList.remove('needs-compile');
    btn.classList.add('compiled');
}

function compilationSources() {
    saveCurrentFile();
    return sourceFiles();
}

function currentSourceEntry() {
    return currentProject ? `${currentProject}/${currentFile}`
        : examplePaths[currentFile] || `_examples/${currentFile || 'main'}.ark`;
}

// Every playground source, with the editor's text as the current entry.
function sourceFiles() {
    const files = {};
    for (const [id, project] of Object.entries(projects)) {
        for (const [name, source] of Object.entries(project.files)) {
            files[`${id}/${name}`] = source;
        }
    }
    for (const [id, example] of Object.entries(examples)) {
        const path = examplePaths[id] || `_examples/${id}.ark`;
        if (Object.hasOwn(files, path)) throw new Error(`Duplicate source path: ${path}`);
        files[path] = example.code;
    }
    for (const [path, source] of Object.entries(bundledExamples)) {
        if (!Object.hasOwn(files, path)) files[path] = source;
    }
    const entry = currentSourceEntry();
    if (editor) files[entry] = editor.getValue();
    return { entry, files };
}

// The compiler's symbol at `position` in the editor's file, or null.
async function symbolAt(model, position) {
    if (!wasmReady || model !== editor?.getModel()) return null;
    try {
        return await compiler.symbolAt(sourceFiles(), { line: position.lineNumber, column: position.column });
    } catch {
        return null;
    }
}

// The hover text for `symbol`: what it is, and where it is defined and used.
function describeSymbol(symbol) {
    const signature = `${symbol.kind} ${symbol.name}${symbol.type ? `: ${symbol.type}` : ''}`;
    const { file, start } = symbol.definition;
    const where = file === symbol.at.file ? `line ${start.line}` : `${file}:${start.line}`;
    const uses = symbol.references.length;
    return [signature, `Defined at ${where} · ${uses} reference${uses === 1 ? '' : 's'}`];
}

// The builtin function or member at `position`, for when no program name is there.
async function builtinAt(model, position) {
    const word = model.getWordAtPosition(position);
    if (!word) return null;
    const before = model.getLineContent(position.lineNumber).slice(0, word.startColumn - 1);
    const table = /\.\s*$/.test(before) && model === editor?.getModel() ? await symbolTable(position.lineNumber) : null;
    const builtin = window.arkadeDescribe(before, word.word, table);
    return builtin && { ...builtin, range: new monaco.Range(position.lineNumber, word.startColumn, position.lineNumber, word.endColumn) };
}

// The read-only builtins.ark that go to definition shows for a builtin, and its line per key.
function builtinDeclarations() {
    const uri = monaco.Uri.parse('arkade-builtins:///builtins.ark');
    const { text, lines } = window.arkadeDeclarations();
    const model = monaco.editor.getModel(uri) || monaco.editor.createModel(text, 'arkade', uri);
    if (model.getValue() !== text) model.setValue(text);
    return { model, lines };
}

function registerSymbolProviders() {
    // An editor showing builtins.ark, such as its peek, is read-only.
    monaco.editor.onDidCreateEditor(view => view.onDidChangeModel(() => {
        if (view.getModel()?.uri.scheme === 'arkade-builtins') view.updateOptions({ readOnly: true });
    }));
    const range = location => new monaco.Range(
        location.start.line, location.start.column, location.end.line, location.end.column);
    monaco.languages.registerHoverProvider('arkade', {
        provideHover: async (model, position) => {
            const symbol = await symbolAt(model, position);
            const builtin = !symbol && await builtinAt(model, position);
            if (builtin) {
                const contents = [{ value: '```arkade\n' + builtin.declaration + '\n```' }];
                return { range: builtin.range, contents: builtin.doc ? [...contents, { value: builtin.doc }] : contents };
            }
            if (!symbol?.at.start) return null;
            const [signature, where] = describeSymbol(symbol);
            return {
                range: range(symbol.at),
                contents: [{ value: '```arkade\n' + signature + '\n```' }, { value: where }],
            };
        },
    });
    // Going to a definition passes the opener only the definition's start, so its name's range is
    // kept to select it.
    const definitionRanges = new Map();
    // Ctrl+click leaves the cursor elsewhere, and peek looks up the definition at the cursor.
    let builtinPosition = null;
    monaco.languages.registerDefinitionProvider('arkade', {
        provideDefinition: async (model, position) => {
            const symbol = await symbolAt(model, position);
            const builtin = !symbol && await builtinAt(model, position);
            if (builtin) {
                const { model: declarations, lines } = builtinDeclarations();
                const line = lines[builtin.key];
                const column = declarations.getLineContent(line).indexOf(builtin.key) + 1;
                if (model === editor.getModel()) builtinPosition = position;
                return { uri: declarations.uri, range: new monaco.Range(line, column, line, column + builtin.key.length) };
            }
            if (!symbol?.definition.start) return null;
            const { file } = symbol.definition;
            if (file === symbol.at.file) return { uri: model.uri, range: range(symbol.definition) };
            // Another file opens through the editor opener below; Monaco needs its model.
            const source = sourceFiles().files[file];
            if (source === undefined) return null;
            const uri = monaco.Uri.from({ scheme: 'arkade', path: `/${file}` });
            let other = monaco.editor.getModel(uri);
            if (!other) {
                other = monaco.editor.createModel(source, 'arkade', uri);
                // A peek at the definition can edit its file.
                other.onDidChangeContent(() => {
                    storeSourcePath(file, other.getValue());
                    lint();
                });
            } else if (other.getValue() !== source) other.setValue(source);
            definitionRanges.set(uri.toString(), range(symbol.definition));
            return { uri, range: range(symbol.definition) };
        },
    });
    monaco.editor.registerEditorOpener?.({
        openCodeEditor: (source, resource, selectionOrPosition) => {
            // builtins.ark is not a playground file, so it opens in place as a peek.
            if (resource.scheme === 'arkade-builtins') {
                if (builtinPosition) editor.setPosition(builtinPosition);
                editor.trigger('builtins', 'editor.action.peekDefinition');
                return true;
            }
            if (resource.scheme !== 'arkade' || !openSourcePath(resource.path.slice(1))) return false;
            const at = !selectionOrPosition ? null : monaco.Range.isIRange(selectionOrPosition)
                ? monaco.Range.lift(selectionOrPosition) : monaco.Range.fromPositions(selectionOrPosition);
            const name = definitionRanges.get(resource.toString());
            const target = !at || (at.isEmpty() && name?.getStartPosition().equals(at.getStartPosition())) ? name : at;
            if (target) {
                editor.setSelection(target);
                editor.revealRangeInCenter(target);
            }
            return true;
        },
    });
    monaco.languages.registerDocumentHighlightProvider('arkade', {
        provideDocumentHighlights: async (model, position) => {
            const symbol = await symbolAt(model, position);
            if (!symbol) return [];
            return [symbol.definition, ...symbol.references]
                .filter(location => location.file === symbol.at.file && location.start)
                .map(location => ({ range: range(location) }));
        },
    });
}

// The last sources that gave the editor's file names, per entry path.
const lastSources = {};

// The line being typed rarely parses, so it is blanked; if the file still does not parse, which
// leaves it no names, the names are those at the cursor's line in the last sources that gave some.
// ponytail: lines added or removed above the cursor since shift those names a line or more; the
// parser recovering from errors would give names in the current text.
async function symbolTable(lineNumber) {
    if (!wasmReady) return null;
    try {
        const { entry, files } = sourceFiles();
        const lines = files[entry].split('\n');
        lines[lineNumber - 1] = '';
        files[entry] = lines.join('\n');
        const at = files => compiler.completionsAt({ entry, files }, { line: lineNumber, column: 1 });
        const table = await at(files);
        if (table.symbols.length) lastSources[entry] = files;
        else if (lastSources[entry]) return await at(lastSources[entry]);
        return table;
    } catch {
        return null;
    }
}

// Compile the source code, first retrying a failed compiler load
async function doCompile() {
    if (!editor || (!wasmReady && !await initCompiler())) return;

    const source = editor.getValue();
    clearErrors();

    try {
        const { entry, files } = compilationSources();
        const optimize = document.getElementById('optimize-toggle').checked;
        const { artifact, debug, diagnostics } = await compiler.compile({ entry, files }, { optimize });
        markDiagnostics(diagnostics, entry);
        if (artifact === null) {
            showErrors(diagnostics, entry);
            return;
        }
        lastCompiledSource = source;
        displayJson(artifact);
        displayAsm(artifact, debug);
        showSuccess(artifact, diagnostics.filter(d => d.severity === 'warning').length);
        renderDiagnostics(diagnostics, entry);
        markCompiled();
    } catch (err) {
        showError(err.message);
    }
}

let jsonEditor;

// The artifact in a read-only editor, with its large nodes folded.
function displayJson(artifact) {
    const container = document.getElementById('json-output');
    jsonEditor ??= monaco.editor.create(container, {
        language: 'json',
        theme: 'arkade-dark',
        readOnly: true,
        automaticLayout: true,
        minimap: { enabled: false },
        fontFamily: '"Geist Mono", ui-monospace, monospace',
        scrollBeyondLastLine: false,
        fontSize: 13,
        foldingStrategy: 'indentation',
        showFoldingControls: 'always',
        ariaLabel: 'Artifact JSON',
    });
    const text = JSON.stringify(artifact, null, 2);
    // Folds land a few hundred milliseconds after the text, so the text stays transparent until then.
    // Opacity rather than visibility keeps keyboard focus in the editor.
    container.style.opacity = '0';
    jsonEditor.setValue(text);
    const model = jsonEditor.getModel();
    const version = model.getVersionId();
    const current = () => model.getVersionId() === version;
    // unfoldAll resolves once the latest text's fold regions exist; a superseded call then folds nothing.
    jsonEditor.getAction('editor.unfoldAll').run()
        .then(() => current() && jsonEditor.getAction('editor.fold').run({ levels: 1, selectionLines: largeNodes(text) }))
        .finally(() => { if (current()) container.style.opacity = ''; });
}

// The 0-based first lines of keyed arrays and objects with 50 or more lines inside their brackets.
// ponytail: reads JSON.stringify(_, null, 2)'s layout, where only a node's own brackets end a line;
// walk the parsed value instead if the text ever comes from elsewhere.
function largeNodes(text) {
    const open = [], large = [];
    text.split('\n').forEach((line, i) => {
        if (/[[{]$/.test(line)) {
            open.push(line.endsWith('": [') || line.endsWith('": {') ? i : -1);
        } else if (/^\s*[\]}],?$/.test(line)) {
            const start = open.pop();
            if (start >= 0 && i - start > 50) large.push(start);
        }
    });
    return large;
}

// Display Assembly output
function displayAsm(artifact, debug) {
    const container = document.getElementById('asm-output');
    linkAsmToSource(container);
    let html = '';
    asmRuns = [];
    for (const group of artifact.functions ?? []) {
        if (group.arkade?.asm.length) {
            html += `<span class="asm-function">${group.name} <span class="asm-variant">(arkade script)</span></span>\n`;
            html += arkadeScriptListing(group.arkade.asm, group.sourceMap ?? debug?.functions[group.name]?.sourceMap) + '\n';
        }
        for (const leaf of group.leaves) {
            const label = leaf.name === group.name ? group.name : `${group.name}/${leaf.name}`;
            html += `<span class="asm-function">${label} <span class="asm-variant">(tapscript leaf)</span></span>\n`;
            html += highlightAsm(leaf.asm) + '\n\n';
        }
    }
    container.innerHTML = html || '<span class="comment">No functions compiled</span>';
}

function escapeHtml(text) {
    return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// The Arkade Script source map ranges shown in the assembly tab, indexed by their `data-run`.
let asmRuns = [];
// They locate source only while the editor shows the source they were compiled from.
const sourceRuns = () => (editor?.getValue() === lastCompiledSource ? asmRuns : []);
let sourceDecorations = [];

// Highlight assembly code
function highlightToken(token) {
    const text = escapeHtml(token);
    if (token.startsWith('OP_')) return `<span class="asm-opcode">${text}</span>`;
    if (token.startsWith('<') && token.endsWith('>')) return `<span class="asm-placeholder">${text}</span>`;
    return text;
}

function highlightAsm(asm) {
    const tokens = Array.isArray(asm) ? asm : asm.split(' ');
    return tokens.map(highlightToken).join(' ');
}

// The Arkade Script one source statement per line: its line number, its tokens and its
// `require` message. Tokens the compiler adds itself get a line without a number.
function arkadeScriptListing(asm, sourceMap = []) {
    const lines = [];
    let next = 0;
    const unmapped = end => {
        if (next < end) lines.push({ tokens: [next, end] });
    };
    for (const range of sourceMap) {
        unmapped(range.asm[0]);
        lines.push({ tokens: range.asm, range, run: asmRuns.push(range) - 1 });
        next = range.asm[1];
    }
    unmapped(asm.length);
    return lines.map(({ tokens, range, run }) => {
        const code = asm.slice(tokens[0], tokens[1]).map(highlightToken).join(' ');
        const message = range?.message
            ? ` <span class="asm-comment">; ${escapeHtml(range.message)}</span>`
            : '';
        const attributes = range ? ` class="asm-line asm-run" data-run="${run}"` : ' class="asm-line"';
        return `<div${attributes}><span class="asm-line-number">${range ? range.start[0] : ''}</span>`
            + `<span class="asm-code">${code}${message}</span></div>`;
    }).join('');
}

const before = (a, b) => a[0] < b[0] || (a[0] === b[0] && a[1] <= b[1]);

// The runs of the narrowest statement containing `line`:`column`.
function innermostRuns(runs, line, column) {
    const at = [line, column];
    const containing = runs
        .map((range, run) => ({ range, run }))
        .filter(({ range }) => before(range.start, at) && before(at, range.end));
    if (!containing.length) return [];
    const size = ({ range }) => (range.end[0] - range.start[0]) * 1e6 + range.end[1] - range.start[1];
    const smallest = Math.min(...containing.map(size));
    const innermost = containing.filter(entry => size(entry) === smallest);
    return innermost.filter(({ range }) => range.start.join() === innermost[0].range.start.join())
        .map(({ run }) => run);
}

function markRuns(runs, className) {
    const container = document.getElementById('asm-output');
    container.querySelectorAll(`.asm-run.${className}`).forEach(el => el.classList.remove(className));
    for (const run of runs) {
        container.querySelectorAll(`.asm-run[data-run="${run}"]`).forEach(el => el.classList.add(className));
    }
    if (className === 'cursor') container.querySelector('.asm-run.cursor')?.scrollIntoView?.({ block: 'nearest' });
}

function editorRange(range) {
    return new monaco.Range(range.start[0], range.start[1], range.end[0], range.end[1]);
}

function linkAsmToSource(container) {
    if (container.dataset.linked) return;
    container.dataset.linked = 'true';
    const hover = run => {
        const range = sourceRuns()[run];
        markRuns(range ? [run] : [], 'hover');
        if (typeof monaco === 'undefined' || !editor?.deltaDecorations) return;
        const decorations = range ? [{
            range: editorRange(range),
            options: { className: 'source-map-highlight' },
        }] : [];
        sourceDecorations = editor.deltaDecorations(sourceDecorations, decorations);
        if (range) editor.revealRangeInCenterIfOutsideViewport(editorRange(range));
    };
    container.addEventListener('mouseover', event => {
        const run = event.target.closest('.asm-run')?.dataset.run;
        hover(run === undefined ? undefined : Number(run));
    });
    container.addEventListener('click', event => {
        const range = sourceRuns()[event.target.closest('.asm-run')?.dataset.run];
        if (!range || typeof monaco === 'undefined' || !editor) return;
        const selection = editorRange(range);
        editor.setSelection(selection);
        editor.revealRangeInCenter(selection);
        editor.focus();
    });
    container.addEventListener('mouseleave', () => hover(undefined));
}

// Show compilation success
function showSuccess(artifact, warningCount = 0) {
    const statusEl = document.getElementById('compile-status');
    const count = artifact.functions.length;
    const funcCount = ` &mdash; ${count} function${count !== 1 ? 's' : ''}`;
    const warningLabel = warningCount ? ` &mdash; ${warningCount} warning${warningCount !== 1 ? 's' : ''}` : '';
    statusEl.innerHTML = `<i class="fas fa-check-circle"></i> Compiled${funcCount}${warningLabel}`;
    statusEl.className = `compile-status ${warningCount ? 'warning' : 'success'}`;
}

// List `diagnostics` in the Diagnostics tab, one per line; those in the open file link to
// their location. The badge counts errors, or warnings when there are none.
function renderDiagnostics(diagnostics, entry) {
    const output = document.getElementById('errors-output');
    const count = document.getElementById('error-count');
    const errors = diagnostics.filter(d => d.severity === 'error').length;
    output.innerHTML = diagnostics.map(d => {
        const location = d.file === entry && d.start
            ? ` data-line="${d.start.line}" data-column="${d.start.column}"`
            : '';
        return `<div class="diagnostic ${d.severity}"${location}>${escapeHtml(formatDiagnostic(d))}</div>`;
    }).join('');
    output.classList.toggle('warning', errors === 0);
    count.textContent = diagnostics.length ? String(errors || diagnostics.length) : '';
    count.classList.toggle('visible', diagnostics.length > 0);
    count.classList.toggle('warning', errors === 0);
    if (!output.dataset.linked && output.addEventListener) {
        output.dataset.linked = 'true';
        output.addEventListener('click', event => {
            const target = event.target.closest('.diagnostic[data-line]');
            if (!target || !editor) return;
            const position = { lineNumber: Number(target.dataset.line), column: Number(target.dataset.column) };
            editor.setPosition(position);
            editor.revealPositionInCenter(position);
            editor.focus();
        });
    }
}

let lintTimer = null;

// Diagnose the sources while typing, without touching the outputs of the last compile.
function lint() {
    clearTimeout(lintTimer);
    lintTimer = setTimeout(async () => {
        if (!wasmReady || !editor) return;
        try {
            const { entry, files } = sourceFiles();
            const optimize = document.getElementById('optimize-toggle').checked;
            const diagnostics = await compiler.check({ entry, files }, { optimize });
            markDiagnostics(diagnostics, entry);
            renderDiagnostics(diagnostics, entry);
        } catch {}
    }, 300);
}

// Show error
function showError(message, count = 1) {
    const statusEl = document.getElementById('compile-status');
    statusEl.innerHTML = `<i class="fas fa-times-circle"></i> Error`;
    statusEl.className = 'compile-status error';

    const errorsTab = document.getElementById('errors-output');
    const errorCount = document.getElementById('error-count');

    errorsTab.textContent = message;
    errorsTab.classList.remove('warning');
    errorCount.textContent = String(count);
    errorCount.classList.remove('warning');
    errorCount.classList.add('visible');

    // Switch to errors tab
    switchTab('errors');
}

function showErrors(diagnostics, entry) {
    const errors = diagnostics.filter(d => d.severity === 'error');
    showError('', errors.length);
    renderDiagnostics(diagnostics, entry);

    // Select the first error in the entry, the file in the editor.
    const first = errors.find(d => d.file === entry && d.start);
    if (first && editor) {
        editor.revealLineInCenter(first.start.line);
        editor.setSelection(markerRange(first));
    }
}

function formatDiagnostic(d) {
    const location = d.start ? `${d.file}:${d.start.line}:${d.start.column}` : d.file;
    return `${d.severity}${d.code ? `[${d.code}]` : ''}: ${d.message} (${location})`;
}

function markerRange(d) {
    return {
        startLineNumber: d.start.line,
        startColumn: d.start.column,
        endLineNumber: d.end.line,
        endColumn: d.end.column,
    };
}

function markDiagnostics(diagnostics, entry) {
    if (typeof monaco === 'undefined' || !editor?.getModel) return;
    const markers = diagnostics.filter(d => d.file === entry && d.start).map(d => ({
        ...markerRange(d),
        severity: d.severity === 'error' ? monaco.MarkerSeverity.Error : monaco.MarkerSeverity.Warning,
        message: d.code ? `[${d.code}] ${d.message}` : d.message,
    }));
    monaco.editor.setModelMarkers(editor.getModel(), 'arkade', markers);
}

// Clear errors
function clearErrors() {
    const output = document.getElementById('errors-output');
    const count = document.getElementById('error-count');
    output.textContent = '';
    output.classList.remove('warning');
    count.textContent = '';
    count.classList.remove('visible', 'warning');
    const statusEl = document.getElementById('compile-status');
    statusEl.textContent = '';
    statusEl.className = 'compile-status';
    markDiagnostics([]);
}

// Switch output tab
function switchTab(tabName) {
    // Update tab buttons
    document.querySelectorAll('.tab').forEach(tab => {
        tab.classList.toggle('active', tab.dataset.tab === tabName);
    });

    // Update tab content
    document.querySelectorAll('.output-tab').forEach(content => {
        content.classList.toggle('active', content.id === `${tabName}-output`);
    });
}

// Copy to clipboard
async function copyOutput() {
    const activeTab = document.querySelector('.output-tab.active');
    if (!activeTab) return;

    const text = activeTab.id === 'json-output' ? jsonEditor?.getValue() ?? '' : activeTab.textContent;
    try {
        await navigator.clipboard.writeText(text);
        // Visual feedback
        const btn = document.getElementById('copy-btn');
        btn.innerHTML = '<i class="fas fa-check"></i>';
        setTimeout(() => {
            btn.innerHTML = '<i class="fas fa-copy"></i>';
        }, 1500);
    } catch (err) {
        console.error('Failed to copy:', err);
    }
}

// Resizable panels
function initResizer() {
    const divider = document.getElementById('divider');
    const editorPanel = document.querySelector('.editor-panel');
    let isResizing = false;

    divider.addEventListener('mousedown', (e) => {
        isResizing = true;
        divider.classList.add('dragging');
        document.body.style.cursor = 'col-resize';
        document.body.style.userSelect = 'none';
    });

    document.addEventListener('mousemove', (e) => {
        if (!isResizing) return;

        const containerWidth = document.querySelector('main').offsetWidth;
        const newWidth = (e.clientX / containerWidth) * 100;

        if (newWidth > 20 && newWidth < 80) {
            editorPanel.style.flex = `0 0 ${newWidth}%`;
        }
    });

    document.addEventListener('mouseup', () => {
        if (isResizing) {
            isResizing = false;
            divider.classList.remove('dragging');
            document.body.style.cursor = '';
            document.body.style.userSelect = '';
        }
    });
}

// Initialize sidebar resizer
function initSidebarResizer() {
    const divider = document.getElementById('sidebar-divider');
    const sidebar = document.getElementById('sidebar');
    let isResizing = false;

    divider.addEventListener('mousedown', (e) => {
        isResizing = true;
        divider.classList.add('dragging');
        document.body.style.cursor = 'col-resize';
        document.body.style.userSelect = 'none';
    });

    document.addEventListener('mousemove', (e) => {
        if (!isResizing) return;

        const newWidth = e.clientX;
        if (newWidth > 150 && newWidth < 400) {
            sidebar.style.width = `${newWidth}px`;
        }
    });

    document.addEventListener('mouseup', () => {
        if (isResizing) {
            isResizing = false;
            divider.classList.remove('dragging');
            document.body.style.cursor = '';
            document.body.style.userSelect = '';
        }
    });
}

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    // Load user data from localStorage
    loadFromStorage();

    // Begin decoding URL hash early (async) so it's ready when Monaco is up
    window._urlCodePromise = loadFromUrl();

    // Expand Examples folder by default
    expandedFolders.add('_examples');

    selectDefaultFile();

    initWorkspaces();
    void initCompiler();

    // Initialize Monaco
    initMonaco();

    // Initialize resizers
    initResizer();
    initSidebarResizer();

    // Tab switching (output tabs)
    document.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => switchTab(tab.dataset.tab));
    });

    // Compile button
    document.getElementById('compile-btn').addEventListener('click', doCompile);
    document.getElementById('optimize-toggle').addEventListener('change', () => {
        syncStudioCompiler();
        if (workspace === 'source') void doCompile();
        else markDirty();
    });

    // Cmd/Ctrl+S → compile (prevent browser save dialog)
    document.addEventListener('keydown', (e) => {
        if (workspace === 'source' && (e.metaKey || e.ctrlKey) && e.key === 's') {
            e.preventDefault();
            doCompile();
        }
    });

    // Copy button
    document.getElementById('copy-btn').addEventListener('click', copyOutput);

    // Share button
    document.getElementById('share-btn').addEventListener('click', shareContract);

    // Compiler picker: the chosen compiler replaces the active one once it starts, unless another is
    // chosen first, and the output then waits for a compile as after an edit.
    document.getElementById('compiler-select').addEventListener('change', async event => {
        const choice = event.target.value;
        const request = ++compilerRequest;
        try {
            if (!await useCompiler(choice, request)) return;
        } catch (err) {
            if (request !== compilerRequest) return;
            // With no compiler active, the next compile starts the page's compiler again.
            const message = `Failed to load compiler ${choice}: ${err.message}`;
            if (compilerName) event.target.value = compilerName;
            else {
                compilerLoading = null;
                studioCompilerError = message;
                syncStudioCompiler();
            }
            console.error('Failed to switch compiler:', err);
            showError(message);
            return;
        }
        const url = new URL(location.href);
        url.searchParams.set('compiler', choice);
        history.replaceState(null, '', url);
        markDirty();
    });

    // Sidebar action buttons
    document.getElementById('new-file-btn').addEventListener('click', promptNewStandaloneFile);
    document.getElementById('new-folder-btn').addEventListener('click', promptNewFolder);

    // Dismiss context menu on click outside
    document.addEventListener('click', hideContextMenu);
    document.addEventListener('contextmenu', (e) => {
        // Only hide if clicking outside the file tree
        if (!e.target.closest('.file-tree') && !e.target.closest('.context-menu')) {
            hideContextMenu();
        }
    });
});
