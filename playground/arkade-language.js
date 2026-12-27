// Arkade Language Definition for Monaco Editor

// Language configuration (for setLanguageConfiguration)
const arkadeLanguageConfig = {
    comments: {
        lineComment: '//',
        blockComment: ['/*', '*/']
    },
    brackets: [
        ['{', '}'],
        ['[', ']'],
        ['(', ')']
    ],
    autoClosingPairs: [
        { open: '{', close: '}' },
        { open: '[', close: ']' },
        { open: '(', close: ')' },
        { open: '"', close: '"' }
    ],
    surroundingPairs: [
        { open: '{', close: '}' },
        { open: '[', close: ']' },
        { open: '(', close: ')' },
        { open: '"', close: '"' }
    ]
};

// Theme definition
const arkadeTheme = {
    base: 'vs-dark',
    inherit: true,
    rules: [
        { token: 'comment', foreground: '6A9955' },
        { token: 'keyword', foreground: 'C586C0' },
        { token: 'type', foreground: '4EC9B0' },
        { token: 'predefined', foreground: 'DCDCAA' },
        { token: 'variable.predefined', foreground: '9CDCFE' },
        { token: 'number', foreground: 'B5CEA8' },
        { token: 'string', foreground: 'CE9178' },
        { token: 'operator', foreground: 'D4D4D4' },
        { token: 'delimiter', foreground: 'D4D4D4' },
        { token: 'identifier', foreground: '9CDCFE' },
        { token: 'annotation', foreground: 'DCDCAA' },
        { token: 'annotation.lint', foreground: '4EC9B0' }
    ],
    colors: {
        'editor.background': '#1e1e1e',
        'editor.foreground': '#d4d4d4',
        'editorLineNumber.foreground': '#858585',
        'editorCursor.foreground': '#aeafad',
        'editor.selectionBackground': '#264f78',
        'editor.inactiveSelectionBackground': '#3a3d41'
    }
};

// Completions; builtin functions and members come from the compiler's builtin docs through arkadeUseDocs.
const S = (label, kind, insertText, detail, documentation) => ({ label, kind, insertText, detail, documentation, snippet: insertText.includes('$') });
const prop = (label, detail) => S(label, 'Property', label, detail);
const scriptFields = [{ name: 'program', type: 'bytes' }, { name: 'version', type: 'int' }];

const arkadeCompletions = [
    // Keywords
    S('contract', 'Keyword', 'contract ${1:Name}(${2:params}) {\n\t$0\n}'),
    S('abstract', 'Keyword', 'abstract contract ${1:Name}(${2:params}) {\n\t$0\n}', 'A contract that other contracts extend with `is`'),
    S('batchable', 'Keyword', 'batchable function ${1:name}(${2:params}) {\n\t$0\n}', 'A function that also accepts a proof, such as one that registers for a batch'),
    S('virtual', 'Keyword', 'virtual function ${1:name}(${2:params}) {\n\t$0\n}', 'A body a contract extending this abstract one may replace'),
    S('override', 'Keyword', 'override function ${1:name}(${2:params}) {\n\t$0\n}', 'Implement an inherited declaration or replace an inherited virtual body'),
    S('super', 'Keyword', 'super.${1:name}(${2:args})', 'Call the parent implementation in an overridden function'),
    S('library', 'Keyword', 'library ${1:Name} {\n\t$0\n}'),
    S('struct', 'Keyword', 'struct ${1:Name} {\n\t${2:int} ${3:field};\n}'),
    S('function', 'Keyword', 'function ${1:name}(${2:params}) {\n\t$0\n}'),
    S('require', 'Keyword', 'require(${1:condition}, "${2:message}");'),
    S('tapscript', 'Keyword', 'tapscript {\n\t$0\n}', 'Tapscript function body'),
    S('if', 'Keyword', 'if (${1:condition}) {\n\t$0\n}'),
    S('else', 'Keyword', 'else {\n\t$0\n}'),
    S('for', 'Keyword', 'for (${1:i}, ${2:item}) in ${3:array} {\n\t$0\n}'),
    S('let', 'Keyword', 'let ${1:name} = ${2:value};'),
    S('private', 'Keyword', 'private function ${1:name}(${2:params}) ${3:bool} {\n\treturn ${4:value};\n}'),
    S('static', 'Keyword', 'static function ${1:name}(${2:params}) ${3:int} {\n\treturn ${4:value};\n}'),
    S('const', 'Keyword', 'const ${1:int} ${2:NAME} = ${3:0};'),
    S('return', 'Keyword', 'return ${1:value};'),
    S('new', 'Keyword', 'new ${1:Contract}(${2:args})'),
    S('import', 'Keyword', 'import "${1:./contract.ark}";', 'Import structs, a contract, or a library from another file'),
    S('pragma', 'Keyword', 'pragma arkade ^${1:0.4.0};', 'Compiler version constraint'),
    S('true', 'Keyword', 'true'),
    S('false', 'Keyword', 'false'),

    // Types
    ...['pubkey', 'signature', 'bytes', 'bytes20', 'bytes32', 'int', 'bool', 'AssetGroup', 'ScriptPubKey'].map(t => S(t, 'TypeParameter', t)),

    // Implicit bindings
    S('tx', 'Variable', 'tx', 'Spending transaction'),
    S('this', 'Variable', 'this', 'Current contract'),
    S('operator', 'Variable', 'operator', 'Arkade operator key'),
    S('operatorExitDelay', 'Variable', 'operatorExitDelay', 'Arkade operator unilateral exit delay'),
];

// Monarch tokenizer definition (for setMonarchTokensProvider); word lists come from the completions.
const completionLabels = kind => arkadeCompletions.filter(item => item.kind === kind).map(item => item.label);
const arkadeMonarch = {
    defaultToken: 'invalid',
    keywords: [...completionLabels('Keyword').filter(label => label !== 'batchable'), 'in', 'is'],
    typeKeywords: completionLabels('TypeParameter'),
    builtinFunctions: [],
    implicitBindings: completionLabels('Variable'),

    tokenizer: {
        root: [
            { include: '@whitespace' },
            [/@(allow|warn|deny|expect)(?=\s*\()/, { token: 'annotation', next: '@lints' }],
            [/(pragma)(\s+)(arkade)\b/, ['keyword', 'white', 'keyword']],
            // `from` is a keyword only before an import path, so a field named `from` stays a name.
            [/from(?=\s*")/, 'keyword'],
            // `as` is a keyword only before an alias in an import list, so a binding named `as` stays a name.
            [/as(?=\s+[a-zA-Z]\w*\s*[,}])/, 'keyword'],
            // `batchable` is a keyword only at the start of a function, so a binding named `batchable` stays a name.
            [/batchable(?=\s+(?:virtual|override|private|static|function)\b)/, 'keyword'],
            [/\d+\.\d+\.\d+/, 'number'],
            [/0x[0-9a-fA-F]*/, 'number.hex'],
            [/\d+(?:_\d+)*/, 'number'],
            [/"(?:[^"\\]|\\.)*"/, 'string'],
            [/[a-zA-Z]\w*/, {
                cases: {
                    '@keywords': 'keyword',
                    '@typeKeywords': 'type',
                    '@builtinFunctions': 'predefined',
                    '@implicitBindings': 'variable.predefined',
                    '@default': 'identifier'
                }
            }],
            [/[{}()\[\]]/, '@brackets'],
            [/[;,.:]/, 'delimiter'],
            [/[=<>!&|^~+\-*\/]+/, 'operator'],
        ],
        // The parenthesized lint ids and reason of a lint attribute, ids spelled as grammar.pest's
        // `attribute_name`; anything else ends the attribute.
        lints: [
            { include: '@whitespace' },
            [/[a-zA-Z][\w-]*/, 'annotation.lint'],
            [/"(?:[^"\\]|\\.)*"/, 'string'],
            [/[(,]/, 'delimiter'],
            [/\)/, { token: 'delimiter', next: '@pop' }],
            [/./, { token: '@rematch', next: '@pop' }],
        ],
        whitespace: [
            [/\s+/, 'white'],
            [/\/\/.*$/, 'comment'],
            [/\/\*/, 'comment', '@comment'],
        ],
        // Block comments do not nest.
        comment: [
            [/[^*]+/, 'comment'],
            [/\*\//, 'comment', '@pop'],
            [/\*/, 'comment'],
        ]
    }
};

let docs = { functions: {}, members: {} };
let functionItems = [];
// Members offered after `<path>.`, keyed by the path with indexes collapsed to `[]`.
let arkadeMembers = {};
// Paths documented under another path, and the members the alias lacks.
const memberAliases = [['tx.input.current', 'tx.inputs[]', ['assets', 'packet']], ['tx.outputs[].assets', 'tx.inputs[].assets', []]];

// Snippet arguments: `bytes[] keys` becomes `[${1:keys}]`, and optional parameters are left out.
const call = (name, params) => `${name}(${params.filter(p => !p.endsWith('?')).map((p, i) => {
    const [type, arg] = p.split(' ');
    return type.endsWith(']') ? `[\${${i + 1}:${arg}}]` : `\${${i + 1}:${arg}}`;
}).join(', ')})`;
const declaration = (name, entry) => entry.params
    ? `function ${name}(${entry.params.join(', ')})${entry.result ? ` ${entry.result}` : ''}`
    : `${entry.type ? `${entry.type} ` : ''}${name}`;
const docItem = (kind, name, entry) => {
    const insert = entry.params ? call(name, entry.params) : entry.index ? `${name}[\${1:${entry.index}}]` : name;
    return S(name, kind, insert, declaration(name, entry).replace(/^function /, ''), entry.doc);
};

// Use `json`, the compiler's builtin docs, for completions, hover and declarations.
function arkadeUseDocs(json) {
    docs = json;
    arkadeMonarch.builtinFunctions = Object.keys(docs.functions);
    functionItems = Object.entries(docs.functions).map(([name, entry]) => docItem('Function', name, entry));
    arkadeMembers = {};
    for (const [key, entry] of Object.entries(docs.members)) {
        const dot = key.lastIndexOf('.');
        (arkadeMembers[key.slice(0, dot)] ??= []).push(docItem(entry.params ? 'Method' : 'Property', key.slice(dot + 1), entry));
    }
    for (const [alias, path, missing] of memberAliases) {
        arkadeMembers[alias] = (arkadeMembers[path] ?? []).filter(item => !missing.includes(item.label));
    }
    for (const path of ['tx.inputs[].script', 'tx.input.current.script', 'tx.outputs[].script']) {
        arkadeMembers[path] = scriptFields.map(field => prop(field.name, field.type));
    }
}

const symbolKinds = { struct: 'Struct', contract: 'Class', library: 'Module', function: 'Function', constant: 'Constant', parameter: 'Variable', variable: 'Variable' };
const symbolItem = s => S(s.name, symbolKinds[s.kind], s.kind === 'function' ? `${s.name}($1)` : s.name, s.type ? `${s.kind}: ${s.type}` : s.kind);

// The path before a trailing `.` in `before`, with indexes collapsed to `[]`, or null.
function memberPath(before) {
    let flat = before;
    while (flat !== (flat = flat.replace(/\[[^\][]*\]/g, '<>')));
    const chain = flat.replaceAll('<>', '[]').match(/([A-Za-z]\w*(?:\[\])*(?:\s*\.\s*[A-Za-z]\w*(?:\[\])*)*)\s*\.\s*$/);
    return chain && chain[1].replace(/\s+/g, '');
}

// The documented path `path` stands for: an `AssetGroup` name stands for `tx.assetGroups[]`.
function documentedPath(path, visible) {
    const group = path.match(/^(\w+)(\..*)?$/);
    if (visible.get(group?.[1])?.type === 'AssetGroup') return `tx.assetGroups[]${group[2] || ''}`;
    const alias = memberAliases.find(([from, , missing]) => (path === from || path.startsWith(from + '.') || path.startsWith(from + '['))
        && !missing.includes(path.slice(from.length + 1).split(/[.[]/)[0]));
    return alias ? alias[1] + path.slice(alias[0].length) : path;
}

// Completions for the cursor: `before` is the line up to the word being typed, and `table` the
// names the compiler sees at the cursor (or null before it is available).
function arkadeComplete(before, table) {
    const { symbols = [], structs = [], members = {} } = table || {};
    const visible = new Map(symbols.map(symbol => [symbol.name, symbol]));
    const path = memberPath(before);
    if (!path) {
        const builtins = [...arkadeCompletions, ...functionItems];
        const labels = new Set(builtins.map(item => item.label));
        return [...builtins, ...[...visible.values()].filter(s => !labels.has(s.name)).map(symbolItem)];
    }
    if (Object.hasOwn(arkadeMembers, path)) return arkadeMembers[path];
    // A binding of the same name hides a library's or contract's members.
    if (Object.hasOwn(members, path) && ['library', 'contract'].includes(visible.get(path)?.kind)) return members[path].map(symbolItem);
    const documented = documentedPath(path, visible);
    if (Object.hasOwn(arkadeMembers, documented)) return arkadeMembers[documented];
    // The type the path names, such as `Signer` for `next.primary` or `bytes` for
    // `tx.outputs[0].script.program`: each prefix's documented type, else its binding's or field's.
    const struct = type => type === 'ScriptPubKey' ? { fields: scriptFields } : structs.find(s => s.name === type);
    let type = '';
    let prefix = '';
    path.split('.').forEach((segment, index) => {
        const name = segment.replace(/(\[\])+$/, '');
        prefix += (index ? '.' : '') + name;
        const entry = docs.members[prefix] ?? docs.members[documentedPath(prefix, visible)];
        type = entry?.type || (index === 0 ? visible.get(name)?.type : struct(type)?.fields.find(f => f.name === name)?.type) || '';
        // Each index drops the outermost size: `int[2][3]` indexed once is `int[3]`.
        for (let level = (segment.length - name.length) / 2; level > 0; level--) type = type.endsWith(']') ? type.replace(/\[[^\]]*\]/, '') : '';
        prefix += segment.slice(name.length);
    });
    if (type.endsWith(']')) return [prop('length', 'Array length')];
    if (/^(bytes(20|32)?|pubkey|signature)$/.test(type)) return [prop('length', 'Length in bytes')];
    return struct(type)?.fields.map(field => prop(field.name, field.type)) || [];
}

// The builtin `word` names after `before`: `{ key, declaration, doc }`, or null.
function arkadeDescribe(before, word, table) {
    const visible = new Map((table?.symbols || []).map(symbol => [symbol.name, symbol]));
    const path = memberPath(before);
    // A member of an expression such as `(x).` is no builtin.
    if (!path && /\.\s*$/.test(before)) return null;
    const [entries, key] = path ? [docs.members, `${documentedPath(path, visible)}.${word}`] : [docs.functions, word];
    if (!Object.hasOwn(entries, key)) return null;
    // A member that completion does not offer, such as `tx.input.current.assets`, does not compile.
    if (path && !arkadeComplete(before, table).some(item => item.label === word)) return null;
    return { key, declaration: declaration(key, entries[key]), doc: entries[key].doc };
}

// The builtins as a read-only declaration file: its `text`, and the 1-based line of each key.
function arkadeDeclarations() {
    const lines = ['// Arkade builtin functions and members, generated by the compiler.'];
    const at = {};
    for (const entries of [docs.functions, docs.members]) {
        for (const [key, entry] of Object.entries(entries)) {
            lines.push('', `// ${entry.doc}`);
            at[key] = lines.length + 1;
            lines.push(`${declaration(key, entry)};`);
        }
    }
    return { text: lines.join('\n'), lines: at };
}

// Export all parts
window.arkadeMonarch = arkadeMonarch;
window.arkadeLanguageConfig = arkadeLanguageConfig;
window.arkadeTheme = arkadeTheme;
window.arkadeComplete = arkadeComplete;
window.arkadeUseDocs = arkadeUseDocs;
window.arkadeDescribe = arkadeDescribe;
window.arkadeDeclarations = arkadeDeclarations;
