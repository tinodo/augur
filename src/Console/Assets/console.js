(() => {
  'use strict';

  const REFRESH_MS = 30000;
  const POLL_MS = 5000;
  const POLL_LIMIT_MS = 120000;
  const REQUESTED_WITH = 'operator-console';
  const CONFIRMATION = 'create-synthetic-draft';
  const PORTAL = 'https://portal.azure.com/';

  const $ = (id) => document.getElementById(id);
  const state = {
    busy: false,
    pending: null,
    pollTimer: null,
    known: new Set(),
    loaded: false,
    snapshot: null,
    subjects: new Map(),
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

  function describeResource(id) {
    const marker = '/providers/';
    const at = id.lastIndexOf(marker);
    if (at < 0) return { name: id, type: '' };
    const parts = id.slice(at + marker.length).split('/');
    const types = parts.slice(1).filter((_, index) => index % 2 === 0);
    return { name: parts[parts.length - 1], type: [parts[0], ...types].join('/') };
  }

  function operationLabel(operation) {
    if (operation === 'upsert') return 'Add or update monitoring';
    if (operation === 'cleanup') return 'Remove monitoring';
    return operation;
  }

  function changeLabel(event) {
    if (event.type === 'feed.resource.deleted.v2' || event.operation === 'delete') return 'Deleted';
    if (event.operation === 'action') return 'Action performed';
    return 'Created or updated';
  }

  function shortTarget(target) {
    return target.startsWith('resource:') ? `resource:${target.slice(9, 17)}...` : target;
  }

  // Azure writes a record for every deployment it runs; they say nothing
  // about the workloads being watched, so they can be hidden.
  function isNoise(subject) {
    return typeof subject === 'string' && /\/providers\/Microsoft\.Resources\/deployments\//i.test(subject);
  }

  function hideNoise() {
    return $('hide-noise').checked;
  }

  function draftResource(draft) {
    const subject = state.subjects.get(draft.target);
    if (subject) return describeResource(subject);
    if (draft.synthetic) return { name: 'Test resource', type: 'synthetic test event' };
    return { name: shortTarget(draft.target), type: 'hashed resource id' };
  }

  function setLive(ok, text) {
    $('live-dot').className = ok ? 'dot ok' : 'dot bad';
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

  function renderCards(snapshot) {
    const queues = snapshot.queues;
    const drafts = snapshot.drafts;

    if (queues.ok) {
      const waiting = queues.items.filter((item) => !item.failed);
      const failed = queues.items.filter((item) => item.failed);
      const total = waiting.reduce((sum, item) => sum + item.approximateMessages, 0);
      const failedTotal = failed.reduce((sum, item) => sum + item.approximateMessages, 0);
      $('kpi-backlog').textContent = String(total);
      $('kpi-backlog-note').textContent = total === 0
        ? 'All caught up. Nothing is waiting.'
        : 'Messages are waiting to be processed.';
      $('kpi-failed').textContent = String(failedTotal);
      $('kpi-failed-note').textContent = failedTotal === 0
        ? 'Nothing has failed.'
        : 'Messages the system could not process. They are kept for 7 days.';
      $('card-failed').className = failedTotal === 0 ? 'card' : 'card alert';
    } else {
      $('kpi-backlog').textContent = '?';
      $('kpi-backlog-note').textContent = 'The queues could not be read.';
      $('kpi-failed').textContent = '?';
      $('kpi-failed-note').textContent = 'The queues could not be read.';
      $('card-failed').className = 'card';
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
        $('kpi-latest-note').textContent = 'Drafts appear when resources change.';
      }
    } else {
      $('kpi-drafts').textContent = '?';
      $('kpi-drafts-note').textContent = 'The drafts could not be read.';
      $('kpi-latest').textContent = '?';
      $('kpi-latest-note').textContent = '';
    }
  }

  function renderQueues(snapshot) {
    const list = $('queues');
    clear(list);
    const queues = snapshot.queues;
    const byName = new Map(queues.items.map((item) => [item.name, item]));
    $('flow-q1').textContent = byName.has('herald-events') ? String(byName.get('herald-events').approximateMessages) : '?';
    $('flow-q2').textContent = byName.has('augur-monitoring-candidates') ? String(byName.get('augur-monitoring-candidates').approximateMessages) : '?';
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

  function renderFeed(snapshot) {
    const body = $('feed-body');
    clear(body);
    const feed = snapshot.feed;
    if (!feed.ok) {
      $('feed-meta').textContent = '';
      const row = make('tr');
      const cell = make('td', 'empty', 'Herald\u2019s archive could not be read right now.');
      cell.colSpan = 4;
      row.append(cell);
      body.append(row);
      return;
    }
    const hide = hideNoise();
    const items = hide ? feed.items.filter((event) => !isNoise(event.subject)) : feed.items;
    const hidden = feed.items.length - items.length;
    $('feed-meta').textContent = `Newest ${feed.items.length}`
      + (hidden > 0 ? `, ${hidden} deployment records hidden` : '')
      + (feed.truncated ? ' (very large archive; the newest events may be missing)' : '');
    if (items.length === 0) {
      const row = make('tr');
      const cell = make('td', 'empty', feed.items.length === 0
        ? 'Herald has not captured any changes in the last two days.'
        : 'Only Azure deployment records in the newest events. Untick the box above to see them.');
      cell.colSpan = 4;
      row.append(cell);
      body.append(row);
      return;
    }
    const drafted = new Set(snapshot.drafts.ok ? snapshot.drafts.items.map((item) => item.target) : []);
    for (const event of items) {
      const row = make('tr');
      const when = make('td');
      when.append(make('span', '', ago(event.observedAt)));
      when.append(make('span', 'sub', formatTime(event.observedAt)));
      row.append(when);
      row.append(make('td', '', changeLabel(event)));
      const resource = describeResource(event.subject);
      const target = make('td');
      target.append(make('span', 'mono', resource.name));
      if (resource.type) target.append(make('span', 'sub', resource.type));
      row.append(target);
      const augur = make('td');
      augur.append(drafted.has(event.targetId)
        ? make('span', 'chip ok', 'Draft')
        : make('span', 'chip expired', 'No recent draft'));
      row.append(augur);
      body.append(row);
    }
  }

  function renderDrafts(snapshot) {
    const body = $('drafts-body');
    clear(body);
    const drafts = snapshot.drafts;
    if (!drafts.ok) {
      $('drafts-meta').textContent = '';
      const row = make('tr');
      const cell = make('td', 'empty', 'The drafts could not be read right now.');
      cell.colSpan = 4;
      row.append(cell);
      body.append(row);
      return;
    }
    const hide = hideNoise();
    const items = hide
      ? drafts.items.filter((draft) => draft.synthetic || !isNoise(state.subjects.get(draft.target)))
      : drafts.items;
    const hidden = drafts.items.length - items.length;
    $('drafts-meta').textContent = `Newest ${drafts.items.length}`
      + (hidden > 0 ? `, ${hidden} for deployment records hidden` : '')
      + (drafts.truncated ? ' (very large history; the newest drafts may be missing)' : '');
    if (items.length === 0) {
      const row = make('tr');
      const cell = make('td', 'empty', drafts.items.length === 0
        ? 'No drafts yet. Send a test event to see the flow end to end.'
        : 'Only drafts for Azure deployment records in the newest list. Untick the box above to see them.');
      cell.colSpan = 4;
      row.append(cell);
      body.append(row);
      return;
    }
    for (const draft of items) {
      const key = `${draft.id}:${draft.version}`;
      const row = make('tr');
      row.dataset.draft = key;
      row.tabIndex = 0;
      if (state.loaded && !state.known.has(key)) row.className = 'fresh';
      state.known.add(key);

      const when = make('td');
      when.append(make('span', '', ago(draft.observedAt)));
      when.append(make('span', 'sub', formatTime(draft.observedAt)));
      row.append(when);

      row.append(make('td', '', operationLabel(draft.operation)));

      const resource = draftResource(draft);
      const target = make('td');
      target.append(make('span', 'mono', resource.name));
      if (resource.type) target.append(make('span', 'sub', resource.type));
      row.append(target);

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

  function setLink(id, href) {
    const link = $(id);
    if (typeof href === 'string' && href.startsWith(PORTAL)) {
      link.href = href;
      link.hidden = false;
      return true;
    }
    link.hidden = true;
    return false;
  }

  function renderLinks(snapshot) {
    const links = snapshot.links || {};
    const any = [setLink('link-workbook', links.workbook), setLink('link-rg', links.resourceGroup)].some(Boolean);
    $('links-empty').hidden = any;
  }

  function render(snapshot) {
    state.snapshot = snapshot;
    state.subjects = new Map(snapshot.feed.ok ? snapshot.feed.items.map((item) => [item.targetId, item.subject]) : []);
    renderCards(snapshot);
    renderQueues(snapshot);
    renderFeed(snapshot);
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

  async function refresh() {
    if (state.busy) return;
    state.busy = true;
    $('refresh').disabled = true;
    try {
      const response = await api('/api/snapshot');
      render(await response.json());
      hideBanner();
      setLive(true, `Live. Updated ${clock.format(new Date())}`);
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
    fact(list, 'Resource', state.subjects.get(targetId) || (synthetic ? 'Test resource (synthetic test event)' : targetId));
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
    setResult('Sending the test event...', '');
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
      setResult(`Test event ${accepted.eventId} was sent. Waiting for its draft...`, '');
      state.pollTimer = setInterval(refresh, POLL_MS);
      refresh();
    } catch (error) {
      if (error instanceof ApiError && error.kind === 'http' && error.response && error.response.status === 429) {
        const wait = error.response.headers.get('Retry-After');
        setResult(`A test event was sent very recently. Try again in ${wait || 'a few'} seconds.`, 'bad');
      } else {
        setResult(error instanceof ApiError ? error.message : 'The test event could not be sent.', 'bad');
      }
    } finally {
      $('smoke').disabled = !$('smoke-confirm').checked;
    }
  }

  function start() {
    $('refresh').addEventListener('click', refresh);
    $('smoke-confirm').addEventListener('change', () => {
      $('smoke').disabled = !$('smoke-confirm').checked;
    });
    $('smoke').addEventListener('click', sendTest);
    $('hide-noise').addEventListener('change', () => {
      if (state.snapshot) {
        renderFeed(state.snapshot);
        renderDrafts(state.snapshot);
      }
    });
    $('draft-close').addEventListener('click', () => $('draft-dialog').close());
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && $('auto').checked) refresh();
    });
    setInterval(() => {
      if (!document.hidden && $('auto').checked) refresh();
    }, REFRESH_MS);
    refresh();
  }

  start();
})();
