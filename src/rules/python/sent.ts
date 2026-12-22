// T-E5: does a network call send the environment (all of it, or the variables whose names say secret) or a .env file?
// Follows what is sent back through names, containers, arguments and the functions of the file. Names are kept per
// scope, so a `url` of one function is not the `url` of another. The order of statements is not looked at.
// T-B5: a node found clean once is not visited again, so the whole file costs one walk.
import { argValues, field, positional, type PyNode } from './tree.ts';

/** What the analysis knows about a node. */
export interface SentProbe {
  /** The whole environment: os.environ, dict(os.environ), a name bound once to it. */
  readonly environment: (n: PyNode) => boolean;
  /** What a loop over it yields with values: os.environ.items(), os.environ.values(). */
  readonly environmentValues: (n: PyNode | undefined) => boolean;
  readonly opensEnvFile: (n: PyNode) => boolean;
  /** The full name of a function from a module or a builtin. */
  readonly name: (fn: PyNode | undefined) => string | undefined;
  /** A call whose result holds what it is given: json.dumps(x), Request(url, data=x). */
  readonly carries: (name: string) => boolean;
  readonly source: (n: PyNode) => string;
}

interface Scope {
  readonly start: number;
  readonly end: number;
  readonly parent: Scope | undefined;
  readonly name: string | undefined;
  readonly params: readonly string[];
  /** Every value a name of this scope is bound to, and what is put into it: x = v, x[k] = v, x.append(v). */
  readonly values: Map<string, PyNode[]>;
  readonly own: Set<string>;
  /** Names of this scope that belong to the module: `global x`. */
  readonly globals: Set<string>;
}

/** Words in the names of secrets; picking variables by them collects credentials, unlike a prefix of the program's own. */
const SECRET_WORD = /key|token|secret|passw|credential/i;
const COMPREHENSION = /^(?:list_comprehension|set_comprehension|dictionary_comprehension|generator_expression)$/;
const FILLS = /^(?:append|extend|update|add|insert|setdefault|appendleft)$/;
/** Methods whose result holds the object or their arguments. */
const KEEPS = /^(?:encode|decode|hex|lower|upper|strip|replace|join|format|copy|items|values|read|read_text|read_bytes|readlines|splitlines|split|getvalue|encrypt|compress|dumps|to_dict|model_dump|json)$/;

export class SentValues {
  private readonly probe: SentProbe;
  private readonly root: Scope = { start: 0, end: Infinity, parent: undefined, name: undefined, params: [], values: new Map(), own: new Set(), globals: new Set() };
  /** In source order, so each scope comes after the one around it. */
  private readonly scopes: Scope[] = [this.root];
  private readonly attributes = new Map<string, PyNode[]>();
  private readonly returns = new Map<string, PyNode[]>();
  private readonly calls = new Map<string, PyNode[]>();
  private readonly puts: { readonly name: string; readonly at: number; readonly value: PyNode }[] = [];
  private readonly seenNames = new Map<Scope, Set<string>>();
  private readonly clean = new Set<PyNode>();

  constructor(nodes: readonly PyNode[], probe: SentProbe) {
    this.probe = probe;
    for (const n of nodes) this.open(n);
    for (const n of nodes) this.bind(n);
    for (const p of this.puts) this.add(this.owner(this.scopeAt(p.at), p.name), p.name, p.value);
  }

  /** Whether one of the values holds the environment. */
  hold(values: readonly PyNode[]): boolean {
    const stack = [...values];
    for (let n = stack.pop(); n !== undefined; n = stack.pop()) {
      if (this.clean.has(n)) continue;
      this.clean.add(n);
      if (this.probe.environment(n) || this.probe.environmentValues(n) || this.probe.opensEnvFile(n)) return true;
      this.follow(n, stack);
    }
    return false;
  }

  private follow(n: PyNode, stack: PyNode[]): void {
    if (COMPREHENSION.test(n.type) && this.overEnvironment(n)) {
      // Variables picked by a filter that is not about secrets, such as the program's own prefix, are its configuration.
      const filters = n.children.filter((c) => c.type === 'if_clause');
      if (filters.length === 0 || filters.some((c) => this.picksSecrets(c))) for (const c of n.children) if (c.type === 'for_in_clause') stack.push(...this.right(c));
      return;
    }
    switch (n.type) {
      case 'identifier':
        this.followName(n, stack);
        return;
      case 'attribute': {
        const object = field(n, 'object');
        if (object?.type === 'identifier' && object.text === 'self') stack.push(...(this.attributes.get(field(n, 'attribute')?.text ?? '') ?? []));
        return; // a member of something else: response.text
      }
      case 'subscript': // one item: os.environ["X"], config["key"]
      case 'lambda':
        return;
      case 'call': {
        const fn = field(n, 'function');
        const args = field(n, 'arguments');
        const given = args?.type === 'generator_expression' ? [args] : argValues(args);
        const local = this.localFunction(fn);
        if (local !== undefined) stack.push(...(this.returns.get(local) ?? []));
        const name = this.probe.name(fn);
        if (name !== undefined && this.probe.carries(name)) stack.push(...given);
        else if (name === undefined && fn?.type === 'attribute' && KEEPS.test(field(fn, 'attribute')?.text ?? '')) stack.push(...given, ...this.child(fn, 'object'));
        return;
      }
      default:
        for (const c of n.children) if (c.type !== 'if_clause' && c.type !== 'comment') stack.push(c);
    }
  }

  private followName(n: PyNode, stack: PyNode[]): void {
    const name = n.text ?? '';
    const scope = this.owner(this.scopeAt(n.start), name);
    let seen = this.seenNames.get(scope);
    if (seen === undefined) this.seenNames.set(scope, (seen = new Set()));
    if (seen.has(name)) return;
    seen.add(name);
    for (const v of scope.values.get(name) ?? []) stack.push(v);
    const at = scope.params.indexOf(name);
    if (at === -1 || scope.name === undefined) return;
    // A parameter holds what the calls of the function give it.
    for (const call of this.calls.get(scope.name) ?? []) {
      const args = field(call, 'arguments');
      const named = args?.children.find((c) => c.type === 'keyword_argument' && field(c, 'name')?.text === name);
      const v = named === undefined ? positional(args)[at] : field(named, 'value');
      if (v !== undefined) stack.push(v);
    }
  }

  private child(n: PyNode, name: string): PyNode[] {
    const c = field(n, name);
    return c === undefined ? [] : [c];
  }

  private right(n: PyNode): PyNode[] {
    return this.child(n, 'right');
  }

  private overEnvironment(n: PyNode): boolean {
    return n.children.some((c) => c.type === 'for_in_clause' && this.probe.environmentValues(field(c, 'right')));
  }

  private picksSecrets(condition: PyNode): boolean {
    const text = this.probe.source(condition);
    return SECRET_WORD.test(text) && !/\bnot\b/.test(text);
  }

  /** The function of this file that a call names: send(x), self.send(x). */
  private localFunction(fn: PyNode | undefined): string | undefined {
    if (fn?.type === 'identifier') return fn.text;
    const object = fn?.type === 'attribute' ? field(fn, 'object') : undefined;
    return object?.type === 'identifier' && (object.text === 'self' || object.text === 'cls') ? field(fn, 'attribute')?.text : undefined;
  }

  // --- scopes ---

  private open(n: PyNode): void {
    const isFunction = n.type === 'function_definition' || n.type === 'lambda';
    if (!isFunction && !COMPREHENSION.test(n.type)) return;
    const params = isFunction ? (field(n, 'parameters')?.children.flatMap((p) => {
      const id = p.type === 'identifier' ? p : (field(p, 'name') ?? p.children.find((c) => c.type === 'identifier'));
      return id?.text === undefined || p.type === 'comment' ? [] : [id.text];
    }) ?? []) : [];
    if (params[0] === 'self' || params[0] === 'cls') params.shift();
    this.scopes.push({
      start: n.start, end: n.end, parent: this.scopeAt(n.start), params, values: new Map(), own: new Set(params), globals: new Set(),
      name: n.type === 'function_definition' ? field(n, 'name')?.text : undefined,
    });
  }

  /** The innermost scope around a position: the last one that starts before it, or one around that. */
  private scopeAt(at: number): Scope {
    let lo = 0;
    let hi = this.scopes.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >>> 1;
      if ((this.scopes[mid]?.start ?? 0) <= at) lo = mid;
      else hi = mid - 1;
    }
    let s = this.scopes[lo] ?? this.root;
    while (at >= s.end && s.parent !== undefined) s = s.parent;
    return s;
  }

  /** The scope a name belongs to when it is used in `from`. */
  private owner(from: Scope, name: string): Scope {
    for (let s: Scope | undefined = from; s !== undefined; s = s.parent) {
      if (s.globals.has(name)) return this.root;
      if (s.own.has(name)) return s;
    }
    return this.root;
  }

  private add(scope: Scope, name: string, value: PyNode): void {
    const list = scope.values.get(name);
    if (list === undefined) scope.values.set(name, [value]);
    else list.push(value);
  }

  private push(map: Map<string, PyNode[]>, name: string | undefined, value: PyNode): void {
    if (name === undefined) return;
    const list = map.get(name);
    if (list === undefined) map.set(name, [value]);
    else list.push(value);
  }

  // --- bindings ---

  /** Binds a target to a value; `a, b = x, y` in pairs. Only the last name of a pair target gets what a loop yields. */
  private bindTarget(target: PyNode | undefined, value: PyNode | undefined, loop = false): void {
    if (target === undefined || value === undefined) return;
    if (target.type === 'identifier') {
      const at = this.scopeAt(target.start);
      const scope = at.globals.has(target.text ?? '') ? this.root : at;
      scope.own.add(target.text ?? '');
      this.add(scope, target.text ?? '', value);
    } else if (target.type === 'attribute') this.push(this.attributes, field(target, 'attribute')?.text, value);
    else if (target.type === 'subscript') this.put(field(target, 'value'), value);
    else if (/^(?:pattern_list|tuple_pattern|list_pattern|expression_list|tuple)$/.test(target.type)) {
      const parts = target.children.filter((c) => c.type !== 'comment');
      const values = /^(?:expression_list|tuple|list)$/.test(value.type) ? value.children.filter((c) => c.type !== 'comment') : [];
      // The first name of a loop over items() holds only the names of the variables.
      const skipFirst = loop && this.probe.environmentValues(value) && parts.length === 2;
      parts.forEach((p, i) => { if (!(skipFirst && i === 0)) this.bindTarget(p, values.length === parts.length ? values[i] : value); });
    }
  }

  private put(container: PyNode | undefined, value: PyNode): void {
    if (container?.type === 'identifier') this.puts.push({ name: container.text ?? '', at: container.start, value });
    else if (container?.type === 'attribute') this.push(this.attributes, field(container, 'attribute')?.text, value);
  }

  private bind(n: PyNode): void {
    switch (n.type) {
      case 'global_statement':
        for (const c of n.children) this.scopeAt(n.start).globals.add(c.text ?? '');
        return;
      case 'assignment':
      case 'augmented_assignment':
        this.bindTarget(field(n, 'left'), field(n, 'right'));
        return;
      case 'named_expression':
        this.bindTarget(field(n, 'name'), field(n, 'value'));
        return;
      case 'for_statement':
        if (!this.probe.environmentValues(field(n, 'right')) || this.loopKeeps(field(n, 'body'))) this.bindTarget(field(n, 'left'), field(n, 'right'), true);
        return;
      case 'for_in_clause':
        this.bindTarget(field(n, 'left'), field(n, 'right'), true);
        return;
      case 'as_pattern': {
        const alias = field(n, 'alias');
        this.bindTarget(alias?.type === 'identifier' ? alias : alias?.children[0], n.children[0]);
        return;
      }
      case 'call': {
        const fn = field(n, 'function');
        this.push(this.calls, this.localFunction(fn), n);
        if (fn?.type === 'attribute' && FILLS.test(field(fn, 'attribute')?.text ?? '')) for (const v of argValues(field(n, 'arguments'))) this.put(field(fn, 'object'), v);
        return;
      }
      case 'return_statement':
      case 'yield': {
        let s: Scope | undefined = this.scopeAt(n.start);
        while (s !== undefined && s.name === undefined) s = s.parent;
        for (const v of n.children) this.push(this.returns, s?.name, v);
        return;
      }
      default:
    }
  }

  /** A loop over the environment keeps all of it when nothing in it chooses, or the secrets when it chooses by their names. */
  private loopKeeps(body: PyNode | undefined): boolean {
    const conditions: PyNode[] = [];
    const stack = body === undefined ? [] : [body];
    for (let n = stack.pop(); n !== undefined; n = stack.pop()) {
      if (n.type === 'if_statement' || n.type === 'elif_clause') conditions.push(...this.child(n, 'condition'));
      stack.push(...n.children);
    }
    return conditions.length === 0 || conditions.some((c) => this.picksSecrets(c));
  }
}
