(() => {
  'use strict';

  const REFRESH_MS = 30000;
  const POLL_MS = 5000;
  const POLL_LIMIT_MS = 120000;
  const REQUESTED_WITH = 'operator-console';
  const CONFIRMATION = 'create-synthetic-draft';
  const APPROVE = 'approve-monitoring';
  const RETRY = 'retry-monitoring';
  const ASSESS = 'assess-now';
  const SAVE_ROUTES = 'save-routes';
  const TEST_DESTINATION = 'test-destination';
  const PORTAL = 'https://portal.azure.com/';
  const DOCS = 'https://tinodo.github.io/augur/';
  const VIEWS = ['overview', 'approvals', 'rules', 'learning', 'teams', 'pipeline', 'help'];
  const VIEW_KEY = 'augur.view';
  const FAILED_SEEN_KEY = 'augur.failed.seen';

  const $ = (id) => document.getElementById(id);
  const state = {
    busy: false,
    pending: null,
    pollTimer: null,
    known: new Set(),
    loaded: false,
    snapshot: null,
    autopilot: null,
    autopilotUnread: false,
    selected: new Set(),
    dialog: null,
    fastUntil: 0,
    fastTimer: null,
    notifier: null,
    view: 'overview',
    rendered: {},
    learning: null,
    failedTotal: 0,
  };

  const dateTime = new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
  const clock = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' });

  class ApiError extends Error {
    constructor(message, kind, response) {
      super(message);
      this.kind = kind;
      this.response = response;
    }
  }

  function make(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  async function api(path, options) {
    let response;
    try {
      response = await fetch(path, {
        credentials: 'same-origin',
        redirect: 'manual',
        cache: 'no-store',
        ...options,
      });
    } catch (error) {
      throw new ApiError('The console cannot be reached.', 'network');
    }
    if (response.type === 'opaqueredirect' || response.status === 401) {
      throw new ApiError('Your sign-in has expired.', 'session', response);
    }
    if (response.status === 403) {
      throw new ApiError('This account is not allowed to use the console.', 'forbidden', response);
    }
    if (!response.ok) {
      throw new ApiError(`The request failed (${response.status}).`, 'http', response);
    }
    return response;
  }

  function formatTime(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'unknown' : dateTime.format(date);
  }

  function ago(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return 'unknown';
    const seconds = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
    if (seconds < 45) return 'just now';
    const minutes = Math.round(seconds / 60);
    if (minutes < 60) return `${minutes} min ago`;
    const hours = Math.round(minutes / 60);
    if (hours < 48) return `${hours} h ago`;
    return `${Math.round(hours / 24)} days ago`;
  }

  // A relative time that keeps itself right: rows are only rebuilt when their
  // data changes, so the words are refreshed from the stored time instead.
  function agoSpan(value, className) {
    const node = make('span', className || '', ago(value));
    node.dataset.ts = String(value);
    return node;
  }

  function tickAgo() {
    for (const node of document.querySelectorAll('[data-ts]')) {
      node.textContent = ago(node.dataset.ts);
    }
  }

  function plural(count, one, many) {
    return `${count} ${count === 1 ? one : many}`;
  }

  // Rebuilding a table throws away the keyboard focus inside it, so a section
  // is rebuilt only when what it shows has changed.
  function unchanged(key, value) {
    const text = JSON.stringify(value);
    if (state.rendered[key] === text) return true;
    state.rendered[key] = text;
    return false;
  }

  function operationLabel(operation) {
    if (operation === 'upsert') return 'Add or update monitoring';
    if (operation === 'cleanup') return 'Remove monitoring';
    return operation;
  }

  function sourceLabel(kind) {
    if (kind === 'feed.resource.changed.v2') return 'From a resource change';
    if (kind === 'feed.resource.deleted.v2') return 'From a resource deletion';
    return '';
  }

  function shortTarget(target) {
    return target.startsWith('resource:') ? `resource:${target.slice(9, 17)}...` : target;
  }

  function draftTarget(draft) {
    if (draft.synthetic) return { name: 'Test resource', detail: 'simulated delivery' };
    return { name: shortTarget(draft.target), detail: sourceLabel(draft.sourceKind) || 'hashed resource id' };
  }

  function setLive(ok, text, partial) {
    $('live-dot').className = partial ? 'dot warn' : ok ? 'dot ok' : 'dot bad';
    $('live-text').textContent = text;
  }

  function showBanner(message, signIn) {
    $('banner-text').textContent = message;
    $('banner-action').hidden = !signIn;
    $('banner').hidden = false;
  }

  function hideBanner() {
    $('banner').hidden = true;
  }

  // Failed messages are kept for seven days and then go by themselves, so a
  // count that has not grown since the owner last looked at the Pipeline is
  // something to know, not an alarm. What was last seen is kept in this
  // browser only.
  function readSeen() {
    try {
      const value = Number.parseInt(window.localStorage.getItem(FAILED_SEEN_KEY), 10);
      return Number.isFinite(value) ? value : null;
    } catch (ignored) {
      return null;
    }
  }

  function writeSeen(count) {
    try {
      window.localStorage.setItem(FAILED_SEEN_KEY, String(count));
    } catch (ignored) {
      // Storage is switched off; the count then shows as a note each time.
    }
  }

  function setCount(id, count) {
    const node = $(id);
    node.textContent = count > 0 ? String(count) : '';
    node.hidden = count <= 0;
  }

  function renderCards(snapshot) {
    const queues = snapshot.queues;
    const drafts = snapshot.drafts;

    if (queues.ok) {
      const waiting = queues.items.filter((item) => !item.failed);
      const failed = queues.items.filter((item) => item.failed);
      const total = waiting.reduce((sum, item) => sum + item.approximateMessages, 0);
      const failedTotal = failed.reduce((sum, item) => sum + item.approximateMessages, 0);
      state.failedTotal = failedTotal;
      let seen = readSeen();
      if (seen === null || failedTotal < seen || (state.view === 'pipeline' && failedTotal > seen)) {
        seen = failedTotal;
        writeSeen(seen);
      }
      const fresh = failedTotal - seen;
      $('kpi-backlog').textContent = String(total);
      $('kpi-backlog-note').textContent = total === 0
        ? 'All caught up. Nothing is waiting.'
        : 'Messages are waiting to be processed.';
      $('kpi-failed').textContent = String(failedTotal);
      $('kpi-failed-note').textContent = failedTotal === 0
        ? 'Nothing has failed.'
        : fresh > 0
          ? `${plural(fresh, 'message', 'messages')} failed since you last looked. See Pipeline.`
          : 'Set aside after failing five times and kept for 7 days. Nothing new since you last looked.';
      $('card-failed').className = failedTotal === 0 ? 'card' : fresh > 0 ? 'card alert' : 'card watch';
      $('queues-note').hidden = failedTotal === 0;
      setCount('nav-pipeline-count', fresh);
    } else {
      $('kpi-backlog').textContent = '?';
      $('kpi-backlog-note').textContent = 'The queues could not be read.';
      $('kpi-failed').textContent = '?';
      $('kpi-failed-note').textContent = 'The queues could not be read.';
      $('card-failed').className = 'card';
      $('queues-note').hidden = true;
      setCount('nav-pipeline-count', 0);
    }

    if (drafts.ok) {
      const open = drafts.items.filter((item) => !item.expired).length;
      $('kpi-drafts').textContent = String(drafts.items.length);
      $('kpi-drafts-note').textContent = `${open} open for review, ${drafts.items.length - open} expired`;
      if (drafts.items.length > 0) {
        const newest = drafts.items.reduce((best, item) =>
          Date.parse(item.observedAt) > Date.parse(best.observedAt) ? item : best);
        $('kpi-latest').textContent = ago(newest.observedAt);
        $('kpi-latest-note').textContent = formatTime(newest.observedAt);
      } else {
        $('kpi-latest').textContent = 'None yet';
        $('kpi-latest-note').textContent = 'Drafts appear when events arrive.';
      }
    } else {
      $('kpi-drafts').textContent = '?';
      $('kpi-drafts-note').textContent = 'The drafts could not be read.';
      $('kpi-latest').textContent = '?';
      $('kpi-latest-note').textContent = '';
    }

    $('safe-note').textContent = snapshot.simulationEnabled
      ? 'It only reads Augur\u2019s own state and can place one simulated delivery in its inbound queue.'
      : 'It only reads Augur\u2019s own state.';
  }

  function renderQueues(snapshot) {
    const queues = snapshot.queues;
    const byName = new Map(queues.items.map((item) => [item.name, item]));
    $('flow-q1').textContent = byName.has('herald-events') ? String(byName.get('herald-events').approximateMessages) : '?';
    if (unchanged('queues', queues)) return;
    const list = $('queues');
    clear(list);
    if (!queues.ok || queues.items.length === 0) {
      list.append(make('li', 'empty', 'The queues could not be read.'));
      return;
    }
    for (const item of queues.items) {
      const row = make('li');
      row.append(make('span', 'mono', item.name));
      let label;
      let kind;
      if (item.failed) {
        label = item.approximateMessages === 0 ? 'none failed' : `${item.approximateMessages} failed`;
        kind = item.approximateMessages === 0 ? 'chip ok' : 'chip bad';
      } else {
        label = item.exists
          ? (item.approximateMessages === 0 ? 'caught up' : `${item.approximateMessages} waiting`)
          : 'not created yet';
        kind = item.approximateMessages === 0 ? 'chip ok' : 'chip open';
      }
      row.append(make('span', kind, label));
      list.append(row);
    }
  }

  function renderDrafts(snapshot) {
    const drafts = snapshot.drafts;
    if (unchanged('drafts', [drafts, snapshot.simulationEnabled])) return;
    const body = $('drafts-body');
    clear(body);
    if (!drafts.ok) {
      $('drafts-meta').textContent = '';
      const row = make('tr');
      const cell = make('td', 'empty', 'The drafts could not be read right now.');
      cell.colSpan = 4;
      row.append(cell);
      body.append(row);
      return;
    }
    $('drafts-meta').textContent = `Newest ${drafts.items.length}`
      + (drafts.truncated ? ' (very large history; the newest drafts may be missing)' : '');
    if (drafts.items.length === 0) {
      const row = make('tr');
      const cell = make('td', 'empty', snapshot.simulationEnabled
        ? 'No drafts yet. Simulate a delivery to see the flow end to end.'
        : 'No drafts yet. They appear when the feed delivers events.');
      cell.colSpan = 4;
      row.append(cell);
      body.append(row);
      return;
    }
    for (const draft of drafts.items) {
      const key = `${draft.id}:${draft.version}`;
      const row = make('tr');
      row.dataset.draft = key;
      row.tabIndex = 0;
      if (state.loaded && !state.known.has(key)) row.className = 'fresh';
      state.known.add(key);

      const when = make('td');
      when.append(agoSpan(draft.observedAt));
      when.append(make('span', 'sub', formatTime(draft.observedAt)));
      row.append(when);

      row.append(make('td', '', operationLabel(draft.operation)));

      const target = draftTarget(draft);
      const where = make('td');
      where.append(make('span', 'mono', target.name));
      if (target.detail) where.append(make('span', 'sub', target.detail));
      row.append(where);

      const status = make('td');
      status.append(make('span', draft.expired ? 'chip expired' : 'chip open', draft.expired ? 'Expired' : 'Open for review'));
      if (draft.synthetic) status.append(make('span', 'chip test', 'Test'));
      row.append(status);

      row.addEventListener('click', () => openDraft(draft));
      row.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          openDraft(draft);
        }
      });
      body.append(row);
    }
    state.loaded = true;
  }

  function setLink(id, href, prefix) {
    const link = $(id);
    if (typeof href === 'string' && href.startsWith(prefix || PORTAL)) {
      link.href = href;
      link.hidden = false;
      return true;
    }
    link.hidden = true;
    return false;
  }

  function renderLinks(snapshot) {
    const links = snapshot.links || {};
    const any = [
      setLink('link-workbook', links.workbook),
      setLink('link-rg', links.resourceGroup),
      setLink('link-docs', DOCS, DOCS),
    ].some(Boolean);
    $('links-empty').hidden = any;
  }

  function render(snapshot) {
    state.snapshot = snapshot;
    $('simulate-panel').hidden = !snapshot.simulationEnabled;
    renderCards(snapshot);
    renderQueues(snapshot);
    renderDrafts(snapshot);
    renderLinks(snapshot);
    $('who').textContent = snapshot.signedInAs ? `Signed in as ${snapshot.signedInAs}` : '';
    checkPending(snapshot);
  }

  function handleError(error) {
    setLive(false, 'Not connected');
    if (error instanceof ApiError && error.kind === 'session') {
      showBanner('Your sign-in has expired.', true);
    } else if (error instanceof ApiError) {
      showBanner(error.message, false);
    } else {
      showBanner('Something went wrong while reading the console.', false);
    }
  }

  // A timer refresh never redraws under an open window, and "Live" is said
  // only when everything on the page was refreshed.
  async function refresh(options) {
    if (state.busy) return;
    if (options && options.quiet && document.querySelector('dialog[open]')) return;
    state.busy = true;
    $('refresh').disabled = true;
    const autopilotRead = api('/api/autopilot')
      .then((response) => response.json())
      .catch(() => null);
    try {
      const response = await api('/api/snapshot');
      render(await response.json());
      const autopilot = await autopilotRead;
      state.autopilotUnread = !autopilot;
      let partial = false;
      if (autopilot) {
        renderAutopilot(autopilot);
        loadLearning();
      } else {
        // The answer always says whether approvals are on, so no answer is a
        // fault. What is known stays on the page; a page for operators only
        // stays closed until the person is known to be an operator.
        showApStatus('The proposals could not be refreshed just now.');
        partial = true;
        enforceView();
      }
      renderOverview();
      tickAgo();
      hideBanner();
      if (partial) {
        setLive(false, 'Partly live: the proposals could not be refreshed', true);
      } else {
        setLive(true, `Live. Updated ${clock.format(new Date())}`);
      }
    } catch (error) {
      handleError(error);
    } finally {
      state.busy = false;
      $('refresh').disabled = false;
    }
  }

  function fact(list, label, value) {
    if (value === undefined || value === null || value === '') return;
    list.append(make('dt', '', label));
    list.append(make('dd', '', Array.isArray(value) ? value.join(', ') : String(value)));
  }

  function renderFacts(draft, synthetic) {
    const list = $('draft-facts');
    clear(list);
    const operation = draft.operation || {};
    const card = draft.card || {};
    fact(list, 'Proposal', operationLabel(operation.operation));
    const targetId = operation.target && operation.target.resourceId;
    fact(list, 'Target', synthetic ? 'Test resource (simulated delivery)' : targetId);
    fact(list, 'Observed', operation.observedAt && formatTime(operation.observedAt));
    fact(list, 'Review window ends', operation.expiresAt && formatTime(operation.expiresAt));
    fact(list, 'State', draft.status);
    fact(list, 'Signals', card.signalTypes);
    fact(list, 'Limitations', card.limitations);
    fact(list, 'Scope', operation.scopeId);
    fact(list, 'Candidate', draft.candidateId);
    fact(list, 'Content hash', draft.contentHash);
  }

  async function openDraft(draft) {
    const dialog = $('draft-dialog');
    $('draft-title').textContent = `${draft.id} (version ${draft.version})`;
    clear($('draft-facts'));
    $('draft-json').textContent = 'Loading...';
    if (!dialog.open) dialog.showModal();
    try {
      const response = await api(`/api/draft/${encodeURIComponent(draft.id)}/${draft.version}`);
      const body = await response.json();
      renderFacts(body, draft.synthetic);
      $('draft-json').textContent = JSON.stringify(body, null, 2);
    } catch (error) {
      $('draft-json').textContent = error instanceof ApiError ? error.message : 'The draft could not be loaded.';
    }
  }

  function setResult(message, kind) {
    const node = $('smoke-result');
    node.textContent = message;
    node.className = kind ? `result ${kind}` : 'result';
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    state.pending = null;
  }

  function checkPending(snapshot) {
    if (!state.pending || !snapshot.drafts.ok) return;
    const since = state.pending.submittedAt - 2000;
    const match = snapshot.drafts.items.find((item) => item.synthetic && Date.parse(item.observedAt) >= since);
    if (match) {
      const seconds = Math.max(1, Math.round((Date.now() - state.pending.submittedAt) / 1000));
      setResult(`The test draft appeared after about ${seconds} seconds. It is in the table.`, 'good');
      stopPolling();
    } else if (Date.now() > state.pending.until) {
      setResult('No test draft yet. The pipeline may be slow; check the dashboards for failures.', 'bad');
      stopPolling();
    }
  }

  async function sendTest() {
    $('smoke').disabled = true;
    setResult('Placing the simulated delivery...', '');
    try {
      const response = await api('/api/smoke', {
        method: 'POST',
        headers: {
          'X-Requested-With': REQUESTED_WITH,
          'x-ops-confirmation': CONFIRMATION,
        },
      });
      const accepted = await response.json();
      $('smoke-confirm').checked = false;
      stopPolling();
      state.pending = {
        submittedAt: Date.parse(accepted.submittedAt),
        until: Date.now() + POLL_LIMIT_MS,
      };
      setResult(`Simulated delivery ${accepted.eventId} was placed. Waiting for its draft...`, '');
      state.pollTimer = setInterval(() => refresh({ quiet: true }), POLL_MS);
      refresh();
    } catch (error) {
      if (error instanceof ApiError && error.kind === 'http' && error.response && error.response.status === 429) {
        const wait = error.response.headers.get('Retry-After');
        setResult(`A simulated delivery was placed very recently. Try again in ${wait || 'a few'} seconds.`, 'bad');
      } else {
        setResult(error instanceof ApiError ? error.message : 'The simulated delivery could not be placed.', 'bad');
      }
    } finally {
      $('smoke').disabled = !$('smoke-confirm').checked;
    }
  }

  const TYPE_LABELS = {
    'microsoft.storage/storageaccounts': 'Storage account',
    'microsoft.web/sites': 'Function or web app',
    'microsoft.web/serverfarms': 'App Service plan',
    'microsoft.operationalinsights/workspaces': 'Log Analytics workspace',
    'microsoft.insights/components': 'Application Insights',
    'microsoft.network/virtualnetworks': 'Virtual network',
    'microsoft.network/privateendpoints': 'Private endpoint',
    'microsoft.network/privatednszones': 'Private DNS zone',
    'microsoft.eventgrid/systemtopics': 'Event Grid system topic',
  };

  function typeLabel(type) {
    return TYPE_LABELS[String(type).toLowerCase()] || String(type).split('/').pop();
  }

  function money(micros) {
    return (micros / 1000000).toLocaleString(undefined, { style: 'currency', currency: 'USD' });
  }

  function post(path, confirmation, body) {
    return api(path, {
      method: 'POST',
      headers: {
        'X-Requested-With': REQUESTED_WITH,
        'x-ops-confirmation': confirmation,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body || {}),
    });
  }

  async function errorMessage(error, fallback) {
    if (error instanceof ApiError && error.response) {
      try {
        const body = await error.response.clone().json();
        if (body && Array.isArray(body.results) && body.results.length > 0) {
          return [...new Set(body.results.map((item) => item.message).filter(Boolean))].join(' ');
        }
        if (body && body.message) return body.message;
      } catch (ignored) {
        // The body is not JSON; fall back to the generic message.
      }
    }
    return error instanceof ApiError ? error.message : fallback;
  }

  function startFastRefresh() {
    state.fastUntil = Date.now() + POLL_LIMIT_MS;
    if (state.fastTimer) return;
    state.fastTimer = setInterval(() => {
      if (Date.now() > state.fastUntil) {
        clearInterval(state.fastTimer);
        state.fastTimer = null;
        return;
      }
      refresh({ quiet: true });
    }, POLL_MS);
  }

  function showApStatus(message) {
    const node = $('ap-status');
    node.textContent = message;
    node.hidden = !message;
  }

  function setApAction(message, kind) {
    const node = $('ap-action');
    node.textContent = message;
    node.className = kind ? `result ${kind}` : 'result';
  }

  function chipFor(decision) {
    if (decision.state === 'applied') return make('span', 'chip ok', 'Done');
    if (decision.state === 'waiting') return make('span', 'chip waiting', 'Waiting');
    if (decision.state === 'failed') return make('span', 'chip bad', 'Failed');
    return make('span', 'chip bad', 'Not applied');
  }

  function emptyRow(body, columns, text) {
    const row = make('tr');
    const cell = make('td', 'empty', text);
    cell.colSpan = columns;
    row.append(cell);
    body.append(row);
  }

  function linkOrText(text, href, className) {
    if (typeof href === 'string' && href.startsWith(PORTAL)) {
      const link = make('a', className, text);
      link.href = href;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      return link;
    }
    return make('span', className, text);
  }

  function costText(item) {
    return item.kind === 'cleanup' ? 'Frees a rule' : `${money(item.costMicrosUsd)} a month`;
  }

  function updateBulk() {
    const pending = state.autopilot ? state.autopilot.proposals : [];
    const chosen = pending.filter((item) => state.selected.has(item.id));
    const total = chosen.reduce((sum, item) => sum + (item.kind === 'cleanup' ? 0 : item.costMicrosUsd), 0);
    $('ap-approve-selected').disabled = chosen.length === 0;
    $('ap-select-all').disabled = pending.length === 0;
    $('ap-select-all').checked = pending.length > 0 && chosen.length === pending.length;
    $('ap-bulk-note').textContent = chosen.length === 0
      ? ''
      : `${chosen.length} selected, about ${money(total)} a month`;
  }

  function renderPending(data, force) {
    const pending = data.proposals;
    const routing = new Map((data.routing || []).map((entry) => [entry.id, entry]));
    const known = new Set(pending.map((item) => item.id));
    for (const id of [...state.selected]) {
      if (!known.has(id)) state.selected.delete(id);
    }
    $('ap-pending-title').textContent = pending.length === 0
      ? 'Waiting for your approval'
      : `Waiting for your approval (${pending.length})`;
    if (!force && unchanged('pending', [data.ok, data.proposals, data.routing])) {
      updateBulk();
      return;
    }
    const body = $('ap-pending-body');
    clear(body);
    if (!data.ok) {
      emptyRow(body, 5, 'The proposals could not be read right now.');
    } else if (pending.length === 0) {
      emptyRow(body, 5, 'Nothing is waiting for you. Augur proposes monitoring when it finds a resource that needs it.');
    }
    for (const item of pending) {
      const row = make('tr');
      const route = routing.get(item.id) || {};

      const pick = make('td', 'pick');
      if (route.mayApprove) {
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = state.selected.has(item.id);
        box.setAttribute('aria-label', `Select ${item.resource}`);
        box.addEventListener('change', () => {
          if (box.checked) state.selected.add(item.id);
          else state.selected.delete(item.id);
          updateBulk();
        });
        pick.append(box);
      }
      row.append(pick);

      const what = make('td');
      what.append(linkOrText(item.resource, item.resourceLink, 'strong-link'));
      what.append(make('span', 'sub', `${typeLabel(item.resourceType)} in ${item.resourceGroup}`));
      what.append(make('span', 'sub', route.team ? `Team: ${route.team}` : 'No team has declared this resource'));
      if (!route.mayApprove && route.why) what.append(make('span', 'sub', route.why));
      row.append(what);

      const condition = make('td');
      condition.append(make('span', '', item.condition));
      if (item.evidence) condition.append(make('span', 'sub', item.evidence));
      row.append(condition);

      row.append(make('td', 'num', costText(item)));

      const go = make('td', 'go');
      const review = make('button', 'secondary', 'Review');
      review.type = 'button';
      review.addEventListener('click', () => reviewProposal(item));
      go.append(review);
      row.append(go);
      body.append(row);
    }
    updateBulk();
  }

  function renderRules(data) {
    if (unchanged('rules', [data.ok, data.rules])) return;
    const body = $('ap-rules-body');
    clear(body);
    if (!data.ok) {
      emptyRow(body, 5, 'The rules could not be read right now.');
      return;
    }
    if (data.rules.length === 0) {
      emptyRow(body, 5, 'Augur has not created any alert rules yet.');
      return;
    }
    for (const rule of data.rules) {
      const row = make('tr');
      const what = make('td');
      what.append(linkOrText(rule.resource, rule.resourceLink, 'strong-link'));
      what.append(make('span', 'sub', `${typeLabel(rule.resourceType)} in ${rule.resourceGroup}`));
      row.append(what);
      row.append(make('td', '', rule.condition || 'Details are not available.'));
      const since = make('td');
      since.append(agoSpan(rule.since));
      since.append(make('span', 'sub', formatTime(rule.since)));
      row.append(since);
      row.append(make('td', 'num', `${money(rule.costMicrosUsd)} a month`));
      const go = make('td', 'go');
      if (typeof rule.ruleLink === 'string' && rule.ruleLink.startsWith(PORTAL)) {
        go.append(linkOrText('Open rule', rule.ruleLink, ''));
      }
      row.append(go);
      body.append(row);
    }
  }

  function decisionRows(list, data, limit) {
    clear(list);
    const shown = data.decisions.slice(0, limit);
    if (shown.length === 0) {
      list.append(make('li', 'empty', 'Nothing has been approved yet.'));
      return;
    }
    for (const decision of shown) {
      const row = make('li');
      const text = make('div', 'text');
      const head = make('span');
      head.append(chipFor(decision));
      head.append(make('strong', '', decision.headline));
      text.append(head);
      text.append(make('span', 'sub', decision.message));
      text.append(agoSpan(decision.at, 'when'));
      row.append(text);
      if (decision.canRetry && data.operator) {
        const retry = make('button', 'secondary', 'Try again');
        retry.type = 'button';
        retry.addEventListener('click', () => retryDecision(decision, retry));
        row.append(retry);
      }
      list.append(row);
    }
  }

  function renderDecisions(data) {
    if (unchanged('decisions', [data.decisions, data.operator])) return;
    decisionRows($('ap-decisions'), data, data.decisions.length);
    decisionRows($('ov-decisions'), data, 3);
  }

  // The share of the monthly allowance that rules use, drawn as a bar that
  // turns amber near the limit and red at it.
  function setMeter(fillId, fraction) {
    const fill = $(fillId);
    const share = Math.max(0, Math.min(1, Number.isFinite(fraction) ? fraction : 0));
    fill.style.width = `${Math.round(share * 100)}%`;
    fill.parentElement.className = share >= 1 ? 'meter full' : share >= 0.8 ? 'meter near' : 'meter';
  }

  function renderAutopilot(data) {
    state.autopilot = data;
    const enabled = Boolean(data.enabled);
    $('nav-approvals').hidden = !enabled;
    $('nav-rules').hidden = !enabled;
    $('nav-learning').hidden = !(enabled && data.operator);
    $('nav-teams').hidden = !(enabled && data.operator);
    setCount('nav-approvals-count', enabled ? data.proposals.length : 0);
    if (!enabled) {
      enforceView();
      return;
    }

    $('safe-big').textContent = 'Only what you approve';
    $('safe-note').textContent = 'Augur creates an alert rule only after you approve it, and only in its own rules group.';
    $('about-change').textContent = 'Monitoring changes need your approval. Approving one lets Augur create or remove that one alert rule in its rules group. Nothing else in Azure is changed.';

    const budget = data.budget;
    $('ap-budget').textContent = `Rules cost about ${money(budget.committedMicrosUsd)} of ${money(budget.allowanceMicrosUsd)} a month`;
    const share = budget.allowanceMicrosUsd > 0 ? budget.committedMicrosUsd / budget.allowanceMicrosUsd : 0;
    setMeter('ov-meter', share);
    setMeter('rules-meter', share);
    $('rules-budget').textContent = `${money(budget.committedMicrosUsd)} of ${money(budget.allowanceMicrosUsd)} a month is committed to ${plural(data.rules.length, 'rule', 'rules')}. A rule costs roughly ten US cents a month, and Augur refuses an approval that would go over the allowance.`;
    $('assess').hidden = !data.operator;
    $('ap-bulk').hidden = !data.canApprove;
    $('ap-howto').hidden = !data.canApprove;
    const notes = [];
    if (!data.canApprove) notes.push('You can look at the proposals, but only a person who is named as an approver can approve them.');
    if (data.canApprove && !data.signInReady) notes.push('Approving is switched off until an operator sets up the Azure sign-in for this console.');
    if (!data.ok) notes.push('Some of Augur\u2019s state could not be read just now.');
    if (data.unreadable > 0) notes.push(`${data.unreadable} proposal${data.unreadable === 1 ? '' : 's'} could not be checked and ${data.unreadable === 1 ? 'is' : 'are'} hidden.`);
    if (data.expired > 0) notes.push(`${data.expired} expired proposal${data.expired === 1 ? ' is' : 's are'} hidden. Augur proposes them again on its next check.`);
    showApStatus(notes.join(' '));

    renderPending(data);
    renderRules(data);
    renderDecisions(data);
    loadRoutes();
    const links = data.links || {};
    setLink('ap-link-alerts', links.alerts);
    setLink('ap-link-rules', links.rulesGroup);
    enforceView();
  }

  function addFact(list, label, value) {
    if (value === undefined || value === null || value === '') return;
    list.append(make('dt', '', label));
    list.append(make('dd', '', String(value)));
  }

  function openApprovalDialog(items) {
    state.dialog = { items };
    fillApproval(items);
    const single = items.length === 1;
    $('approval-raw').hidden = !single;
    $('approval-raw').open = false;
    $('approval-json').textContent = single ? 'Loading...' : '';
    $('approval-result').textContent = '';
    $('approval-result').className = 'result';
    $('approval-confirm').disabled = false;
    const routing = new Map(((state.autopilot && state.autopilot.routing) || []).map((entry) => [entry.id, entry]));
    const blocked = items.filter((item) => !(routing.get(item.id) || {}).mayApprove);
    $('approval-confirm').hidden = blocked.length > 0;
    if (blocked.length > 0) {
      $('approval-result').textContent = (routing.get(blocked[0].id) || {}).why || 'You cannot approve this.';
      $('approval-result').className = 'result bad';
    }
    $('approval-confirm').textContent = single ? 'Approve' : `Approve ${items.length}`;
    $('approval-cancel').textContent = 'Close';
    const dialog = $('approval-dialog');
    if (!dialog.open) dialog.showModal();
  }

  // Shows what is about to be approved. The approval carries the hash of
  // exactly what is shown here, so the screen and the decision cannot differ.
  function fillApproval(items) {
    const single = items.length === 1;
    $('approval-title').textContent = single
      ? 'Approve this monitoring change'
      : `Approve ${items.length} monitoring changes`;
    const list = $('approval-items');
    clear(list);
    for (const item of items) {
      const entry = make('li');
      entry.append(make('strong', '', item.headline));
      entry.append(make('span', 'sub', item.condition));
      entry.append(make('span', 'sub', costText(item)));
      list.append(entry);
    }
    const facts = $('approval-facts');
    clear(facts);
    if (single) {
      const item = items[0];
      addFact(facts, 'Resource', `${item.resource} (${typeLabel(item.resourceType)}, ${item.resourceGroup})`);
      addFact(facts, 'Severity', item.severity);
      addFact(facts, 'Why', item.rationale);
      addFact(facts, 'Evidence', item.evidence);
      addFact(facts, 'Proposed by', item.model);
      addFact(facts, 'Offer ends', formatTime(item.expiresAt));
    }
    const total = items.reduce((sum, item) => sum + (item.kind === 'cleanup' ? 0 : item.costMicrosUsd), 0);
    $('approval-total').textContent = total > 0
      ? `Together about ${money(total)} a month. Augur creates the rule in its rules group and can remove it again. Nothing else in Azure changes.`
      : 'Augur removes only the rule it created. Nothing else in Azure changes.';
  }

  async function reviewProposal(item) {
    openApprovalDialog([item]);
    try {
      const response = await api(`/api/proposal/${encodeURIComponent(item.id)}`);
      const detail = await response.json();
      const shown = detail.proposal;
      if (!shown || shown.id !== item.id) throw new Error('mismatch');
      // Approve what was just loaded, not what the list showed earlier.
      state.dialog.items = [shown];
      fillApproval([shown]);
      $('approval-json').textContent = `${JSON.stringify(detail.request, null, 2)}\n\nScope:\n${JSON.stringify(detail.scope, null, 2)}`;
    } catch (error) {
      $('approval-json').textContent = 'The request could not be loaded. Close this window and try again.';
      $('approval-confirm').disabled = true;
    }
  }

  function approveSelected() {
    const pending = state.autopilot ? state.autopilot.proposals : [];
    const chosen = pending.filter((item) => state.selected.has(item.id));
    if (chosen.length > 0) openApprovalDialog(chosen);
  }

  async function confirmApproval() {
    if (!state.dialog) return;
    const items = state.dialog.items;
    const result = $('approval-result');
    $('approval-confirm').disabled = true;
    result.textContent = 'Approving...';
    result.className = 'result';
    try {
      const response = await post('/api/approve', APPROVE, {
        items: items.map((item) => ({ id: item.id, hash: item.hash })),
      });
      const body = await response.json();
      if (body.signIn) {
        result.textContent = 'Taking you to Microsoft Entra so Azure can check your own access...';
        window.location.assign(body.signIn);
        return;
      }
      const results = body.results || [];
      const accepted = results.filter((item) => item.status === 'approved' || item.status === 'already_approved').length;
      if (accepted === results.length) {
        const removing = items.every((item) => item.kind === 'cleanup');
        if (items.length === 1) {
          result.textContent = removing
            ? 'Approved. Augur removes the rule within a minute. Its progress shows under Recent decisions.'
            : 'Approved. Augur creates the rule within a minute. Its progress shows under Recent decisions.';
        } else {
          result.textContent = `Approved ${accepted} changes. Augur applies them within a minute.`;
        }
        result.className = 'result good';
        $('approval-cancel').textContent = 'Close';
        for (const item of items) state.selected.delete(item.id);
      } else {
        const problems = [...new Set(results.filter((item) => item.status !== 'approved' && item.status !== 'already_approved').map((item) => item.message))];
        result.textContent = `${accepted} approved, ${results.length - accepted} not approved. ${problems.join(' ')}`;
        result.className = 'result bad';
      }
      startFastRefresh();
      refresh();
    } catch (error) {
      result.textContent = await errorMessage(error, 'The approval could not be recorded. Nothing was approved.');
      result.className = 'result bad';
      $('approval-confirm').disabled = false;
      refresh();
    }
  }

  async function retryDecision(decision, button) {
    button.disabled = true;
    setApAction('Sending it again...', '');
    try {
      const response = await post('/api/retry', RETRY, { operationId: decision.operationId });
      const body = await response.json();
      const first = (body.results || [])[0];
      setApAction(first ? first.message : 'Sent again.', 'good');
      startFastRefresh();
      refresh();
    } catch (error) {
      setApAction(await errorMessage(error, 'It could not be sent again.'), 'bad');
      button.disabled = false;
    }
  }

  async function assessNow() {
    $('assess').disabled = true;
    setApAction('Asking Augur to check the resources...', '');
    try {
      const response = await post('/api/assess', ASSESS);
      const body = await response.json();
      setApAction(body.message || 'Augur is checking now.', 'good');
      startFastRefresh();
    } catch (error) {
      if (error instanceof ApiError && error.kind === 'http' && error.response && error.response.status === 429) {
        const wait = error.response.headers.get('Retry-After');
        setApAction(`A check was asked for very recently. Try again in ${wait || 'a few'} seconds.`, 'bad');
      } else {
        setApAction(await errorMessage(error, 'The check could not be requested.'), 'bad');
      }
    } finally {
      $('assess').disabled = false;
    }
  }

  async function put(path, confirmation, body) {
    return api(path, {
      method: 'PUT',
      headers: {
        'X-Requested-With': REQUESTED_WITH,
        'x-ops-confirmation': confirmation,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });
  }

  // A short stable id for a destination, so editing a team's list keeps the
  // ids of the destinations that did not change.
  function fnv(text) {
    let hash = 0x811c9dc5;
    for (let index = 0; index < text.length; index += 1) {
      hash ^= text.charCodeAt(index);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash.toString(16).padStart(8, '0');
  }

  function destinationsToText(list) {
    return (list || []).map((item) => `${item.kind} ${item.address}`).join('\n');
  }

  function destinationsFromText(text) {
    const result = [];
    for (const raw of text.split('\n')) {
      const line = raw.trim();
      if (!line) continue;
      let kind;
      let address;
      const split = line.match(/^(email|teams)\s+(\S+)$/i);
      if (split) {
        kind = split[1].toLowerCase();
        address = split[2];
      } else if (/^https:\/\//i.test(line)) {
        kind = 'teams';
        address = line;
      } else if (/^\S+@\S+$/.test(line)) {
        kind = 'email';
        address = line;
      } else {
        throw new Error(`I do not understand this line: ${line}`);
      }
      result.push({ id: `${kind}-${fnv(`${kind}|${address.toLowerCase()}`)}`, kind, address });
    }
    return result;
  }

  function linesOf(text) {
    return text.split('\n').map((item) => item.trim()).filter(Boolean);
  }

  function routeSummary(route) {
    const people = route.approverObjectIds.length;
    const groups = route.approverGroupIds.length;
    const parts = [];
    if (people > 0) parts.push(`${people} ${people === 1 ? 'person' : 'people'}`);
    if (groups > 0) parts.push(`${groups} ${groups === 1 ? 'group' : 'groups'}`);
    if (route.approvalPolicy === 'operators_only') return 'Operators only';
    return parts.length === 0 ? 'Operators only until someone is named' : parts.join(' and ');
  }

  function showRoutesStatus(message, kind) {
    const node = $('routes-action');
    node.textContent = message;
    node.className = kind ? `result ${kind}` : 'result';
  }

  // Who the Notifier is, for the flow that lets only it start the flow. The
  // Notifier reports it itself, so it is right by construction.
  function notifierIdentity(data) {
    if (data && data.notifierPrincipalId) return data.notifierPrincipalId;
    const notifier = state.notifier;
    if (notifier && notifier.principalId) {
      return notifier.name ? `${notifier.name} (object id ${notifier.principalId})` : notifier.principalId;
    }
    return '';
  }

  function destinationLine(route, place, backup) {
    const line = make('span', 'sub');
    const label = place.kind === 'teams' ? 'A Teams channel or chat' : place.address;
    line.append(document.createTextNode(backup ? `${label} (backup)` : label));
    const test = make('button', 'secondary tiny', 'Test');
    test.type = 'button';
    test.title = 'Send a test message to this destination';
    test.addEventListener('click', () => testDestination(route, place, test));
    line.append(test);
    return line;
  }

  async function testDestination(route, place, button) {
    button.disabled = true;
    try {
      const response = await post('/api/destination-test', TEST_DESTINATION, {
        route: route.key,
        destination: place.id,
      });
      const body = await response.json();
      showRoutesStatus(body.message, 'good');
      setTimeout(loadDeliveries, 20000);
      setTimeout(loadDeliveries, 70000);
    } catch (error) {
      showRoutesStatus(await errorMessage(error, 'The test could not be requested just now.'), 'bad');
    } finally {
      button.disabled = false;
    }
  }

  const KIND_LABELS = {
    digest: 'Waiting for approval',
    escalation: 'Overdue, told the backup',
    expiry: 'Expired without a decision',
    outcome: 'Approved changes carried out',
    unowned: 'No team owns it',
    failure: 'A message could not be delivered',
    test: 'Test message',
  };

  const STATUS_LABELS = {
    accepted: ['Accepted', 'ok'],
    failed: ['Failed', 'bad'],
    unknown: ['Not known', 'waiting'],
    refused: ['Not sent', 'bad'],
    skipped: ['Held back', 'waiting'],
    sending: ['Sending', 'waiting'],
  };

  function renderDeliveries(data) {
    state.notifier = data.notifier || null;
    const notes = [];
    if (!data.ready) {
      notes.push('Messages are not set up for this Augur.');
    } else if (!data.notifier) {
      notes.push('The Notifier has not reported yet, so nothing has been sent. It runs every five minutes once its code is published.');
    } else {
      notes.push(`The Notifier last ran ${ago(data.notifier.lastSweepAt)}.`);
    }
    notes.push('Accepted means the channel took the message. It is not proof that anyone read it.');
    $('deliveries-status').textContent = notes.join(' ');
    const body = $('deliveries-body');
    clear(body);
    const items = data.deliveries || [];
    if (items.length === 0) emptyRow(body, 5, 'Nothing has been sent yet.');
    for (const item of items) {
      const row = make('tr');
      const when = make('td');
      when.append(make('strong', '', ago(item.at)));
      when.append(make('span', 'sub', formatTime(item.at)));
      row.append(when);
      const team = make('td');
      team.append(make('strong', '', item.routeName || item.route));
      team.append(make('span', 'sub', item.route));
      row.append(team);
      const channel = item.channel === 'teams' ? 'Teams' : item.channel === 'email' ? 'Email' : 'Unknown';
      row.append(make('td', '', `${channel} (${item.destination})`));
      const what = make('td', '', KIND_LABELS[item.kind] || item.kind);
      if (item.kind !== 'test' && item.count > 0) {
        what.append(make('span', 'sub', `${item.count} ${item.count === 1 ? 'item' : 'items'}`));
      }
      row.append(what);
      const [label, tone] = STATUS_LABELS[item.status] || [item.status, 'waiting'];
      const result = make('td');
      result.append(make('span', `chip ${tone}`, label));
      result.append(make('span', 'sub', item.detail));
      row.append(result);
      body.append(row);
    }
    if (state.routes) renderRoutes(state.routes);
  }

  async function loadDeliveries() {
    if (!state.autopilot || !state.autopilot.operator) return;
    try {
      const response = await api('/api/deliveries');
      renderDeliveries(await response.json());
    } catch (error) {
      $('deliveries-status').textContent = await errorMessage(error, 'The messages could not be read just now.');
    }
  }

  function renderRoutes(data) {
    state.routes = data;
    $('routes').hidden = false;
    const rules = data.rules || {};
    const notes = [];
    notes.push((rules.mailDomains || []).length > 0
      ? `Email can go to addresses at ${rules.mailDomains.join(', ')}.`
      : 'Email is not switched on for this Augur, so no mail is sent.');
    notes.push((rules.teamsHosts || []).length > 0
      ? 'Teams cards go to Workflows webhooks on the approved hosts. In each flow, set who can trigger it to a specific user and enter this identity: ' +
        (notifierIdentity(data) || 'not known yet, the Notifier reports it once it has run') + '.'
      : 'Teams is not switched on for this Augur. An operator adds the host of a Workflows webhook first.');
    if (!data.signInReady) notes.push('Approving is switched off until the Azure sign-in is set up.');
    $('routes-status').textContent = notes.join(' ');

    const routes = data.routes.routes || [];
    const body = $('routes-body');
    clear(body);
    if (routes.length === 0) emptyRow(body, 4, 'No team has a route yet. Until one does, operators approve everything.');
    for (const route of routes) {
      const row = make('tr');
      const name = make('td');
      name.append(make('strong', '', route.name));
      name.append(make('span', 'sub', route.key));
      row.append(name);
      row.append(make('td', '', routeSummary(route)));
      const told = make('td');
      const places = [...(route.destinations || []), ...(route.backupDestinations || [])];
      if (places.length === 0) told.append(make('span', 'sub', 'Nobody is told yet. The proposals only show here.'));
      for (const place of route.destinations || []) {
        told.append(destinationLine(route, place, false));
      }
      for (const place of route.backupDestinations || []) {
        told.append(destinationLine(route, place, true));
      }
      if ((route.backupDestinations || []).length > 0) {
        told.append(make('span', 'sub', `The backup is told after ${Math.round(route.escalationMinutes / 60)} h without an answer.`));
      }
      row.append(told);
      const go = make('td', 'go');
      const edit = make('button', 'secondary', 'Change');
      edit.type = 'button';
      edit.addEventListener('click', () => openRouteDialog(route));
      go.append(edit);
      row.append(go);
      body.append(row);
    }

    const declarations = data.routes.declarations || [];
    const declared = $('declarations-body');
    clear(declared);
    if (declarations.length === 0) emptyRow(declared, 4, 'No scope is declared yet.');
    for (const declaration of declarations) {
      const row = make('tr');
      row.append(make('td', 'mono', declaration.scope));
      const team = make('td');
      team.append(make('strong', '', declaration.team));
      team.append(make('span', 'sub', declaration.routeKey));
      row.append(team);
      row.append(make('td', '', declaration.criticality));
      const go = make('td', 'go');
      const remove = make('button', 'secondary', 'Remove');
      remove.type = 'button';
      remove.addEventListener('click', () => removeDeclaration(declaration));
      go.append(remove);
      row.append(go);
      declared.append(row);
    }
  }

  async function loadRoutes() {
    if (!state.autopilot || !state.autopilot.operator) {
      $('routes').hidden = true;
      return;
    }
    try {
      const response = await api('/api/routes');
      renderRoutes(await response.json());
      loadDeliveries();
    } catch (error) {
      $('routes').hidden = false;
      showRoutesStatus(await errorMessage(error, 'The teams could not be read just now.'), 'bad');
    }
  }

  async function saveRoutes(next, output) {
    const current = state.routes ? state.routes.routes : { version: 0, routes: [], declarations: [] };
    try {
      const response = await put('/api/routes', SAVE_ROUTES, {
        expectedVersion: current.version,
        routes: next.routes,
        declarations: next.declarations,
      });
      const body = await response.json();
      if (state.routes) state.routes.routes = body.routes;
      renderRoutes(state.routes);
      output('Saved.', 'good');
      return true;
    } catch (error) {
      output(await errorMessage(error, 'The change could not be saved.'), 'bad');
      if (error instanceof ApiError && error.response && error.response.status === 409) loadRoutes();
      return false;
    }
  }

  function openRouteDialog(route) {
    state.editing = route ? route.key : null;
    $('route-title').textContent = route ? `Team: ${route.name}` : 'Add a team';
    $('route-key').value = route ? route.key : '';
    $('route-key').disabled = Boolean(route);
    $('route-name').value = route ? route.name : '';
    $('route-users').value = route ? route.approverObjectIds.join('\n') : '';
    $('route-groups').value = route ? route.approverGroupIds.join('\n') : '';
    $('route-policy').value = route ? route.approvalPolicy : 'declared_with_write_access';
    $('route-destinations').value = route ? destinationsToText(route.destinations) : '';
    $('route-backups').value = route ? destinationsToText(route.backupDestinations) : '';
    $('route-digest').value = route ? route.digestMinutes : 1440;
    $('route-escalate').value = route ? route.escalationMinutes : 480;
    $('route-remove').hidden = !route;
    const principal = notifierIdentity(state.routes);
    $('route-hint').textContent = principal
      ? `For a Teams address: in the flow, set who can trigger it to a specific user and enter ${principal}. Copy the address without the sig part.`
      : '';
    $('route-result').textContent = '';
    $('route-result').className = 'result';
    const dialog = $('route-dialog');
    if (!dialog.open) dialog.showModal();
  }

  function routeFromDialog() {
    const key = state.editing || $('route-key').value.trim();
    return {
      key,
      name: $('route-name').value.trim(),
      approverObjectIds: linesOf($('route-users').value),
      approverGroupIds: linesOf($('route-groups').value),
      destinations: destinationsFromText($('route-destinations').value),
      backupDestinations: destinationsFromText($('route-backups').value),
      approvalPolicy: $('route-policy').value,
      digestMinutes: Number($('route-digest').value),
      escalationMinutes: Number($('route-escalate').value),
    };
  }

  function dialogOutput(id) {
    return (message, kind) => {
      $(id).textContent = message;
      $(id).className = kind ? `result ${kind}` : 'result';
    };
  }

  async function saveRoute() {
    const output = dialogOutput('route-result');
    let route;
    try {
      route = routeFromDialog();
    } catch (error) {
      output(error.message, 'bad');
      return;
    }
    const current = state.routes.routes;
    const others = current.routes.filter((item) => item.key !== route.key);
    output('Saving...', '');
    const saved = await saveRoutes(
      { routes: [...others, route].sort((a, b) => a.key.localeCompare(b.key)), declarations: current.declarations },
      output);
    if (saved) $('route-dialog').close();
  }

  async function removeRoute() {
    const current = state.routes.routes;
    const key = state.editing;
    const output = dialogOutput('route-result');
    if (current.declarations.some((item) => item.routeKey === key)) {
      output('This team still owns declared scopes. Remove those first.', 'bad');
      return;
    }
    const saved = await saveRoutes(
      { routes: current.routes.filter((item) => item.key !== key), declarations: current.declarations },
      output);
    if (saved) $('route-dialog').close();
  }

  function openDeclarationDialog() {
    const routes = state.routes ? state.routes.routes.routes : [];
    const select = $('declaration-route');
    clear(select);
    for (const route of routes) {
      const option = make('option', '', route.name);
      option.value = route.key;
      select.append(option);
    }
    $('declaration-scope').value = '';
    $('declaration-team').value = '';
    $('declaration-importance').value = 'medium';
    $('declaration-result').textContent = routes.length === 0 ? 'Add a team first.' : '';
    $('declaration-result').className = routes.length === 0 ? 'result bad' : 'result';
    $('declaration-save').disabled = routes.length === 0;
    const dialog = $('declaration-dialog');
    if (!dialog.open) dialog.showModal();
  }

  async function saveDeclaration() {
    const output = dialogOutput('declaration-result');
    const current = state.routes.routes;
    const routeKey = $('declaration-route').value;
    const route = current.routes.find((item) => item.key === routeKey);
    const scope = $('declaration-scope').value.trim().replace(/\/+$/, '');
    const declaration = {
      scope,
      routeKey,
      team: $('declaration-team').value.trim() || (route ? route.name : ''),
      criticality: $('declaration-importance').value,
    };
    const others = current.declarations.filter((item) => item.scope.toLowerCase() !== scope.toLowerCase());
    output('Saving...', '');
    const saved = await saveRoutes({ routes: current.routes, declarations: [...others, declaration] }, output);
    if (saved) $('declaration-dialog').close();
  }

  async function removeDeclaration(declaration) {
    const current = state.routes.routes;
    showRoutesStatus('Saving...', '');
    await saveRoutes(
      { routes: current.routes, declarations: current.declarations.filter((item) => item.scope !== declaration.scope) },
      showRoutesStatus);
  }

  async function showReturnedDecision() {
    const params = new URLSearchParams(window.location.search);
    const id = params.get('decision');
    if (!id) return;
    window.history.replaceState({ view: 'approvals' }, '', '?view=approvals');
    let results;
    try {
      const response = await api(`/api/decision/${encodeURIComponent(id)}`);
      results = (await response.json()).results || [];
    } catch (error) {
      setApAction('The result of your approval could not be shown. Look under Recent decisions below.', 'bad');
      return;
    }
    openDecisionDialog(results);
  }

  function openDecisionDialog(results) {
    state.dialog = null;
    $('approval-title').textContent = 'Your approval';
    const list = $('approval-items');
    clear(list);
    for (const item of results) {
      const entry = make('li');
      const accepted = item.status === 'approved' || item.status === 'already_approved';
      entry.append(make('span', accepted ? 'chip ok' : 'chip bad', accepted ? 'Approved' : 'Not approved'));
      entry.append(make('span', 'sub', item.message));
      list.append(entry);
    }
    clear($('approval-facts'));
    $('approval-total').textContent = '';
    $('approval-raw').hidden = true;
    $('approval-confirm').hidden = true;
    $('approval-cancel').textContent = 'Close';
    $('approval-result').textContent = '';
    $('approval-result').className = 'result';
    const dialog = $('approval-dialog');
    if (!dialog.open) dialog.showModal();
    startFastRefresh();
    refresh();
  }

  // ---- Views: one page of the console at a time, chosen by ?view= ----------
  //
  // The address, not the fragment, names the view: the sign-in redirect keeps
  // a query and drops a fragment. After a sign-in the address has no view, so
  // the one in use is remembered for this tab.

  const VIEW_TITLES = {
    overview: 'Overview',
    approvals: 'Approvals',
    rules: 'Rules',
    learning: 'Learning',
    teams: 'Teams',
    pipeline: 'Pipeline',
    help: 'Help',
  };

  function viewFromLocation() {
    const params = new URLSearchParams(window.location.search);
    if (params.has('decision')) return 'approvals';
    const asked = params.get('view');
    if (VIEWS.includes(asked)) return asked;
    try {
      const kept = window.sessionStorage.getItem(VIEW_KEY);
      if (VIEWS.includes(kept)) return kept;
    } catch (ignored) {
      // Session storage is off; the page then opens on the overview.
    }
    return 'overview';
  }

  // Until the first answer arrives nothing is known about the person, so
  // nothing is refused yet. When the first answer failed, nothing is known
  // either, and a page for operators only stays closed.
  function viewAllowed(name) {
    const data = state.autopilot;
    if (name === 'learning' || name === 'teams') {
      return data ? data.enabled && data.operator : !state.autopilotUnread;
    }
    if (name === 'approvals' || name === 'rules') return !data || data.enabled;
    return true;
  }

  function showView(name, options) {
    const target = VIEWS.includes(name) && viewAllowed(name) ? name : 'overview';
    state.view = target;
    for (const id of VIEWS) $(`view-${id}`).hidden = id !== target;
    for (const link of document.querySelectorAll('.tabs a')) {
      if (link.dataset.view === target) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    document.title = target === 'overview' ? 'Augur operations' : `${VIEW_TITLES[target]} \u00b7 Augur operations`;
    try {
      window.sessionStorage.setItem(VIEW_KEY, target);
    } catch (ignored) {
      // Session storage is off; the view is simply not remembered.
    }
    if (options && options.push) {
      window.history.pushState({ view: target }, '', `?view=${target}`);
    }
    if (options && options.focus) $(`h-${target}`).focus();
    if (target === 'pipeline') {
      writeSeen(state.failedTotal);
      if (state.snapshot) renderCards(state.snapshot);
    }
    if (target === 'learning') loadLearning();
  }

  function enforceView() {
    if (!viewAllowed(state.view)) {
      showView('overview', { push: false });
      window.history.replaceState({ view: 'overview' }, '', '?view=overview');
    }
  }

  function onViewLink(event) {
    const link = event.target instanceof Element ? event.target.closest('a[data-view], a[data-view-link]') : null;
    if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    showView(link.dataset.view || link.dataset.viewLink, { push: true, focus: true });
  }

  // ---- Overview ------------------------------------------------------------

  function summarize() {
    const snapshot = state.snapshot;
    const data = state.autopilot;
    const unreadable = [];
    if (!snapshot.queues.ok) unreadable.push('the queues');
    if (data && data.enabled && !data.ok) unreadable.push('the proposals');
    if (unreadable.length > 0) {
      return {
        tone: 'problem',
        icon: '!',
        title: 'Part of this page could not be read',
        detail: `Augur could not read ${unreadable.join(' and ')} just now. Try again in a moment; if it stays, open the dashboards from Help.`,
      };
    }

    const attention = [];
    const seen = readSeen();
    const fresh = seen === null ? 0 : Math.max(0, state.failedTotal - seen);
    if (fresh > 0) {
      attention.push(`${plural(fresh, 'message has', 'messages have')} failed since you last looked. See Pipeline.`);
    }
    if (data && data.enabled && data.canApprove && !data.signInReady) {
      attention.push('Approving is switched off until an operator sets up the Azure sign-in for this console.');
    }
    if (attention.length > 0) {
      return { tone: 'attention', icon: '!', title: 'Augur is working, and something needs a look', detail: attention.join(' ') };
    }

    const parts = [];
    if (!data || !data.enabled) {
      parts.push('Monitoring changes are not switched on for this Augur, so nothing is proposed for approval.');
    } else {
      const waiting = data.proposals.length;
      parts.push(waiting === 0
        ? 'Nothing waits for your approval.'
        : `${plural(waiting, 'change waits', 'changes wait')} for your approval.`);
      parts.push(`${plural(data.rules.length, 'alert rule is', 'alert rules are')} in place.`);
    }
    if (state.failedTotal > 0) {
      parts.push(`${plural(state.failedTotal, 'older failed message', 'older failed messages')} will disappear by themselves.`);
    }
    return { tone: 'good', icon: '\u2713', title: 'Augur is working', detail: parts.join(' ') };
  }

  function renderOverviewPending(data) {
    const list = $('ov-pending');
    const routing = new Map((data.routing || []).map((entry) => [entry.id, entry]));
    if (unchanged('ov-pending', [data.ok, data.proposals.slice(0, 3), data.routing])) return;
    clear(list);
    if (!data.ok) {
      list.append(make('li', 'empty', 'The proposals could not be read right now.'));
      return;
    }
    if (data.proposals.length === 0) {
      list.append(make('li', 'empty', 'Nothing is waiting for you.'));
      return;
    }
    for (const item of data.proposals.slice(0, 3)) {
      const row = make('li');
      const text = make('div', 'text');
      text.append(make('strong', '', item.resource));
      text.append(make('span', 'sub', `${typeLabel(item.resourceType)} \u00b7 ${item.condition}`));
      row.append(text);
      const route = routing.get(item.id) || {};
      if (route.mayApprove) {
        const review = make('button', 'secondary', 'Review');
        review.type = 'button';
        review.addEventListener('click', () => reviewProposal(item));
        row.append(review);
      }
      list.append(row);
    }
  }

  function renderOverviewLearning(data) {
    const operator = Boolean(data && data.enabled && data.operator);
    $('card-model').hidden = !operator;
    $('card-learned').hidden = !operator;
    if (!operator) return;
    const learning = state.learning;
    const learned = learning && learning.learned;
    if (!learned) {
      const note = !learning
        ? 'Reading what Augur learned\u2026'
        : learning.unavailable
          ? 'What Augur learned could not be read just now.'
          : 'Augur has not published what it learned yet.';
      $('ov-model').textContent = '\u2013';
      $('ov-model-note').textContent = note;
      $('ov-learned').textContent = '\u2013';
      $('ov-learned-note').textContent = note;
      return;
    }
    const today = new Date().toISOString().slice(0, 10);
    const calls = learned.modelCalls;
    const used = calls.day === today ? calls.used : 0;
    $('ov-model').textContent = calls.limit > 0 ? `${used} of ${calls.limit}` : String(used);
    $('ov-model-note').textContent = 'Questions to the model today (UTC). Learned answers are reused.';
    const classes = learned.types.reduce((sum, type) => sum + type.classes.length, 0);
    $('ov-learned').textContent = String(learned.types.length);
    $('ov-learned-note').textContent = `${plural(classes, 'class', 'classes')} of size or tier. See Learning.`;
  }

  function renderOverview() {
    const snapshot = state.snapshot;
    if (!snapshot) return;
    const data = state.autopilot;
    const summary = summarize();
    $('status').className = `status ${summary.tone}`;
    $('status-icon').textContent = summary.icon;
    $('status-title').textContent = summary.title;
    $('status-detail').textContent = summary.detail;

    if (data && data.enabled) {
      const waiting = data.proposals.length;
      $('ov-waiting').textContent = String(waiting);
      $('ov-waiting-note').textContent = waiting === 0
        ? 'Nothing is waiting for you.'
        : data.canApprove
          ? 'Open Approvals to review them.'
          : 'Only a named approver can approve them.';
      $('ov-rules').textContent = String(data.rules.length);
      $('ov-rules-note').textContent = `${money(data.budget.committedMicrosUsd)} of ${money(data.budget.allowanceMicrosUsd)} a month`;
      $('flow-proposals').textContent = String(waiting);
      $('flow-rules').textContent = String(data.rules.length);
      renderOverviewPending(data);
    } else {
      $('ov-waiting').textContent = '\u2013';
      $('ov-waiting-note').textContent = 'Monitoring changes are not switched on.';
      $('ov-rules').textContent = '\u2013';
      $('ov-rules-note').textContent = 'Nothing is created from here.';
      $('flow-proposals').textContent = '\u2013';
      $('flow-rules').textContent = '\u2013';
      const list = $('ov-pending');
      clear(list);
      list.append(make('li', 'empty', 'Approvals are not switched on for this Augur.'));
    }
    renderOverviewLearning(data);
  }

  // ---- Learning --------------------------------------------------------------

  const OPERATOR_WORDS = {
    GreaterThan: 'above',
    GreaterThanOrEqual: 'at or above',
    LessThan: 'below',
    LessThanOrEqual: 'at or below',
  };

  const STATISTIC_WORDS = {
    median: 'the middle value',
    p95: 'the 95th percentile',
    p99: 'the 99th percentile',
    max: 'the highest value',
  };

  function number(value) {
    return Number(value).toLocaleString(undefined, { maximumFractionDigits: 4 });
  }

  function duration(text) {
    const match = /^PT(\d+)([MH])$/.exec(text) || /^P(\d+)(D)$/.exec(text);
    if (!match) return text;
    const unit = { M: 'minute', H: 'hour', D: 'day' }[match[2]];
    const count = Number(match[1]);
    return `${count} ${unit}${count === 1 ? '' : 's'}`;
  }

  // The rule in plain words. A level that is measured is described by how it
  // is measured, because the number depends on the resource.
  function ruleSentence(signal) {
    const level = signal.form === 'fixed'
      ? number(signal.threshold)
      : `${number(signal.factor)} times ${STATISTIC_WORDS[signal.statistic] || signal.statistic} of the resource\u2019s own last 14 days`;
    return `${signal.aggregation} ${signal.metric} is ${OPERATOR_WORDS[signal.operator] || signal.operator} ${level} over ${duration(signal.window)}, checked every ${duration(signal.frequency)}.`;
  }

  function classTitle(learned) {
    return learned.facts.length === 0
      ? 'Every resource of this type'
      : learned.facts.map((entry) => `${entry.path} = ${entry.value}`).join(', ');
  }

  function typeCard(type) {
    const card = make('details', 'panel type-card');
    const head = make('summary');
    const name = make('span', 'type-title');
    name.append(make('span', 'type-name', typeLabel(type.type)));
    name.append(make('span', 'sub mono', type.type));
    head.append(name);
    const chips = make('span');
    chips.append(make('span', 'chip info', plural(type.classes.length, 'class', 'classes')));
    const signals = type.classes.reduce((sum, item) => sum + item.signals.length, 0);
    chips.append(make('span', 'chip expired', plural(signals, 'rule idea', 'rule ideas')));
    head.append(chips);
    card.append(head);

    const body = make('div', 'type-body');
    body.append(make('p', 'note', type.classProperties.length > 0
      ? `Told apart by: ${type.classProperties.join(', ')}.`
      : type.projectionRefused
        ? 'The model could not choose which settings tell sizes apart; Augur asks again after a day. Until then one answer covers every resource of this type.'
        : 'Not split into classes: one answer covers every resource of this type.'));
    for (const learned of type.classes) {
      const block = make('div', 'class-block');
      const top = make('div', 'class-head');
      top.append(make('strong', '', classTitle(learned)));
      if (learned.learnedAt) top.append(agoSpan(learned.learnedAt, 'note'));
      block.append(top);
      if (learned.signals.length === 0) {
        block.append(make('p', 'note', 'The model found no metric worth a rule for this class.'));
      }
      for (const signal of learned.signals) {
        const line = make('div', 'rule-line');
        line.append(make('span', 'sentence', ruleSentence(signal)));
        const how = signal.form === 'fixed'
          ? 'The level has a meaning of its own.'
          : 'The level is measured by Augur for each resource, not stated by the model.';
        line.append(make('span', 'why', signal.rationale ? `${signal.rationale} ${how}` : how));
        block.append(line);
      }
      body.append(block);
    }
    card.append(body);
    return card;
  }

  function renderLearning() {
    const learning = state.learning;
    const learned = learning && learning.learned;
    // The day is part of the key: the meter must follow the UTC day even
    // when nothing else changed.
    const key = learning
      ? [learning.published, learning.unavailable, learned, new Date().toISOString().slice(0, 10)]
      : null;
    if (unchanged('learning', key)) return;

    const list = $('learning-list');
    clear(list);
    $('learning-asof').textContent = '';
    $('learning-day').textContent = '';
    setMeter('learning-meter', 0);
    if (!learning) {
      $('learning-status').textContent = 'Reading what Augur has learned\u2026';
      $('learning-meter-note').textContent = 'Reading\u2026';
      return;
    }
    if (learning.unavailable) {
      $('learning-status').textContent = 'What Augur has learned could not be read just now. Try again in a moment.';
      $('learning-meter-note').textContent = 'Not known right now.';
      return;
    }
    if (!learned) {
      $('learning-status').textContent = 'Augur has not published what it learned yet. It does so when it learns something new and at each of its six-hourly checks, so look again later.';
      $('learning-meter-note').textContent = 'Not known yet.';
      return;
    }

    const today = new Date().toISOString().slice(0, 10);
    const calls = learned.modelCalls;
    const used = calls.day === today ? calls.used : 0;
    $('learning-asof').textContent = `As of ${formatTime(learned.asOf)}`;
    $('learning-day').textContent = `UTC day ${today}`;
    setMeter('learning-meter', calls.limit > 0 ? used / calls.limit : 0);
    $('learning-meter-note').textContent = calls.limit > 0
      ? `${used} of ${calls.limit} model calls reserved today. Every question counts, including one the model could not answer. Answers are kept and reused, so a quiet day needs none.`
      : 'No model calls are allowed today, so Augur can only use what it learned before.';
    $('learning-status').textContent = learned.types.length === 0
      ? 'Augur has not learned anything yet. It asks the model the first time it meets a resource type.'
      : `${plural(learned.types.length, 'resource type', 'resource types')} learned${learned.truncated ? '. Not all of them are listed' : ''}.`;
    for (const type of learned.types) list.append(typeCard(type));
  }

  async function loadLearning() {
    if (!state.autopilot || !state.autopilot.enabled || !state.autopilot.operator) {
      state.learning = null;
      return;
    }
    try {
      const response = await api('/api/learning');
      state.learning = await response.json();
    } catch (error) {
      state.learning = { published: false, unavailable: true, learned: null };
    }
    renderLearning();
    renderOverviewLearning(state.autopilot);
  }

  function start() {
    $('route-add').addEventListener('click', () => openRouteDialog(null));
    $('route-save').addEventListener('click', saveRoute);
    $('route-remove').addEventListener('click', removeRoute);
    $('route-cancel').addEventListener('click', () => $('route-dialog').close());
    $('route-close').addEventListener('click', () => $('route-dialog').close());
    $('declaration-add').addEventListener('click', openDeclarationDialog);
    $('declaration-save').addEventListener('click', saveDeclaration);
    $('declaration-cancel').addEventListener('click', () => $('declaration-dialog').close());
    $('declaration-close').addEventListener('click', () => $('declaration-dialog').close());
    $('refresh').addEventListener('click', refresh);
    $('assess').addEventListener('click', assessNow);
    $('ap-approve-selected').addEventListener('click', approveSelected);
    $('ap-select-all').addEventListener('change', () => {
      const pending = state.autopilot ? state.autopilot.proposals : [];
      state.selected.clear();
      if ($('ap-select-all').checked) {
        for (const item of pending) state.selected.add(item.id);
      }
      renderPending(state.autopilot, true);
    });
    $('approval-confirm').addEventListener('click', confirmApproval);
    $('approval-cancel').addEventListener('click', () => $('approval-dialog').close());
    $('approval-close').addEventListener('click', () => $('approval-dialog').close());
    $('smoke-confirm').addEventListener('change', () => {
      $('smoke').disabled = !$('smoke-confirm').checked;
    });
    $('smoke').addEventListener('click', sendTest);
    $('draft-close').addEventListener('click', () => $('draft-dialog').close());
    document.addEventListener('click', onViewLink);
    window.addEventListener('popstate', () => showView(viewFromLocation(), { focus: true }));
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && $('auto').checked) refresh({ quiet: true });
    });
    setInterval(() => {
      if (!document.hidden && $('auto').checked) refresh({ quiet: true });
    }, REFRESH_MS);
    showView(viewFromLocation(), { push: false });
    showReturnedDecision();
    refresh();
  }

  start();
})();
