import { app, auth } from './firebase-auth.js';
import { onAuthStateChanged } from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js';
import {
  getFirestore,
  collection,
  doc,
  getDoc,
  getDocs,
  setDoc,
  addDoc,
  deleteDoc,
  query,
  orderBy,
  limit,
  serverTimestamp,
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js';

const db = getFirestore(app);

const state = {
  uid: null,
  plan: 'Pro SOC',
  activeFolderFilter: 'ALL',
  folders: [],
  files: [],
  notes: [],
  teamMembers: [],
  pendingDelete: null,
};

function byId(id) {
  return document.getElementById(id);
}

function formatDateValue(ts) {
  if (!ts) return 'Just now';
  let dateObj = null;
  if (typeof ts.toDate === 'function') {
    dateObj = ts.toDate();
  } else if (ts instanceof Date) {
    dateObj = ts;
  } else if (typeof ts === 'string' || typeof ts === 'number') {
    dateObj = new Date(ts);
  }
  if (!dateObj || Number.isNaN(dateObj.getTime())) return 'Just now';
  return dateObj.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
  });
}

function formatFileSizeInput(rawSize) {
  const trimmed = String(rawSize || '').trim();
  if (!trimmed) return '';
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const bytes = Number.parseFloat(trimmed);
    if (!Number.isFinite(bytes) || bytes < 0) return '';
    if (bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const value = bytes / Math.pow(1024, i);
    return `${value % 1 === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[i]}`;
  }
  return trimmed;
}

function showWorkspaceError(message) {
  const alertEl = byId('workspaceErrorAlert');
  const textEl = byId('workspaceErrorText');
  if (!alertEl || !textEl) return;
  textEl.textContent = message;
  alertEl.classList.remove('d-none');
}

function clearWorkspaceError() {
  const alertEl = byId('workspaceErrorAlert');
  const textEl = byId('workspaceErrorText');
  if (!alertEl || !textEl) return;
  textEl.textContent = '';
  alertEl.classList.add('d-none');
}

function setLoadingState(isLoading) {
  ['filesLoading', 'notesLoading', 'membersLoading'].forEach((id) => {
    const el = byId(id);
    if (el) el.classList.toggle('d-none', !isLoading);
  });
}

function setWorkspaceActionButtonsEnabled(enabled) {
  ['openNewFolderBtn', 'openAddFileBtn', 'openNewNoteBtn', 'openAddMemberBtn'].forEach((id) => {
    const btn = byId(id);
    if (btn) btn.disabled = !enabled;
  });
}

function updateKpiCounts() {
  const foldersEl = byId('kpiFoldersCount');
  const filesEl = byId('kpiFilesCount');
  const notesEl = byId('kpiNotesCount');
  const membersEl = byId('kpiMembersCount');

  if (foldersEl) foldersEl.textContent = String(state.folders.length);
  if (filesEl) filesEl.textContent = String(state.files.length);
  if (notesEl) notesEl.textContent = String(state.notes.length);
  if (membersEl) membersEl.textContent = String(state.teamMembers.length);
}

function createIcon(classes) {
  const icon = document.createElement('i');
  icon.className = classes;
  icon.setAttribute('aria-hidden', 'true');
  return icon;
}

function populateFolderSelectElement(select) {
  if (!select) return;
  const previous = select.value;
  select.replaceChildren();

  const defaultOpt = document.createElement('option');
  defaultOpt.value = '';
  defaultOpt.textContent = 'No folder (Root workspace)';
  select.appendChild(defaultOpt);

  for (const folder of state.folders) {
    const opt = document.createElement('option');
    opt.value = folder.id;
    opt.textContent = folder.name;
    select.appendChild(opt);
  }

  if (previous && state.folders.some((f) => f.id === previous)) {
    select.value = previous;
  }
}

function populateFolderDropdown() {
  populateFolderSelectElement(byId('fileFolderInput'));
  populateFolderSelectElement(byId('scanFolderInput'));
}

function renderFoldersAndFiles() {
  const folderListEl = byId('folderChipsContainer');
  const filesContainer = byId('filesListContainer');
  const filesEmpty = byId('filesEmptyState');
  if (!folderListEl || !filesContainer || !filesEmpty) return;

  folderListEl.replaceChildren();

  const allBtn = document.createElement('button');
  allBtn.type = 'button';
  allBtn.className =
    state.activeFolderFilter === 'ALL'
      ? 'btn btn-primary btn-sm'
      : 'btn btn-outline-light btn-sm';
  allBtn.appendChild(createIcon('fa-solid fa-layer-group'));
  const allSpan = document.createElement('span');
  allSpan.textContent = `All Files (${state.files.length})`;
  allBtn.appendChild(allSpan);
  allBtn.addEventListener('click', () => {
    state.activeFolderFilter = 'ALL';
    renderFoldersAndFiles();
  });
  folderListEl.appendChild(allBtn);

  const folderNameById = new Map();
  for (const folder of state.folders) {
    folderNameById.set(folder.id, folder.name);
    const count = state.files.filter((f) => f.folderId === folder.id).length;

    const group = document.createElement('div');
    group.className = 'btn-group btn-group-sm';
    group.setAttribute('role', 'group');

    const folderBtn = document.createElement('button');
    folderBtn.type = 'button';
    folderBtn.className =
      state.activeFolderFilter === folder.id ? 'btn btn-primary' : 'btn btn-outline-light';
    folderBtn.appendChild(createIcon('fa-regular fa-folder'));
    const labelSpan = document.createElement('span');
    labelSpan.textContent = `${folder.name} (${count})`;
    folderBtn.appendChild(labelSpan);
    folderBtn.addEventListener('click', () => {
      state.activeFolderFilter = state.activeFolderFilter === folder.id ? 'ALL' : folder.id;
      renderFoldersAndFiles();
    });

    const delFolderBtn = document.createElement('button');
    delFolderBtn.type = 'button';
    delFolderBtn.className =
      state.activeFolderFilter === folder.id
        ? 'btn btn-primary'
        : 'btn btn-outline-light text-secondary';
    delFolderBtn.setAttribute('aria-label', `Delete folder ${folder.name}`);
    delFolderBtn.title = `Delete folder ${folder.name}`;
    delFolderBtn.appendChild(createIcon('fa-solid fa-xmark'));
    delFolderBtn.addEventListener('click', () => {
      requestDelete('folders', folder.id, folder.name);
    });

    group.appendChild(folderBtn);
    group.appendChild(delFolderBtn);
    folderListEl.appendChild(group);
  }

  const visibleFiles =
    state.activeFolderFilter === 'ALL'
      ? state.files
      : state.files.filter((f) => f.folderId === state.activeFolderFilter);

  filesContainer.replaceChildren();
  if (visibleFiles.length === 0) {
    filesContainer.classList.add('d-none');
    filesEmpty.classList.remove('d-none');
    const emptyText = byId('filesEmptyText');
    if (emptyText) {
      emptyText.textContent =
        state.activeFolderFilter === 'ALL'
          ? 'No tracked artifacts yet. Create a folder or add file metadata to organize samples.'
          : 'No files in this folder yet. Use "Add File" to assign a file here.';
    }
    return;
  }

  filesEmpty.classList.add('d-none');
  filesContainer.classList.remove('d-none');

  const tableWrap = document.createElement('div');
  tableWrap.className = 'table-responsive';

  const table = document.createElement('table');
  table.className = 'table app-table align-middle mb-0';

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  ['File Name', 'Folder', 'Security Finding', 'Size', 'Added', 'Action'].forEach((col, idx) => {
    const th = document.createElement('th');
    if (idx === 5) th.className = 'text-end';
    th.textContent = col;
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (const file of visibleFiles) {
    const tr = document.createElement('tr');

    const nameTd = document.createElement('td');
    const nameWrap = document.createElement('div');
    nameWrap.className = 'd-flex align-items-center gap-2';
    nameWrap.appendChild(createIcon('fa-regular fa-file-code text-info'));
    const nameSpan = document.createElement('span');
    nameSpan.className = 'fw-semibold text-white font-mono-data small';
    nameSpan.textContent = file.name;
    nameWrap.appendChild(nameSpan);
    nameTd.appendChild(nameWrap);
    tr.appendChild(nameTd);

    const folderTd = document.createElement('td');
    const folderName = file.folderId ? folderNameById.get(file.folderId) : null;
    if (folderName) {
      const badge = document.createElement('span');
      badge.className = 'semantic-label semantic-info';
      badge.appendChild(createIcon('fa-regular fa-folder'));
      const fSpan = document.createElement('span');
      fSpan.textContent = folderName;
      badge.appendChild(fSpan);
      folderTd.appendChild(badge);
    } else {
      const unfiled = document.createElement('span');
      unfiled.className = 'text-muted small';
      unfiled.textContent = 'Unfiled';
      folderTd.appendChild(unfiled);
    }
    tr.appendChild(folderTd);

    const findingTd = document.createElement('td');
    const isVulnerable =
      file.status === 'vulnerable' ||
      file.status === 'malicious' ||
      (Number(file.maliciousCount || 0) + Number(file.suspiciousCount || 0)) > 0;
    const isSafe = file.status === 'safe';

    if (isVulnerable) {
      const flagged = Number(file.maliciousCount || 0) + Number(file.suspiciousCount || 0);
      const total = Number(file.totalEngines || 0);
      const badge = document.createElement('span');
      badge.className = 'semantic-label semantic-critical';
      badge.appendChild(createIcon('fa-solid fa-triangle-exclamation'));
      const txt = document.createElement('span');
      txt.textContent = total > 0 ? `Vulnerability Found (${flagged}/${total})` : 'Vulnerability Found';
      badge.appendChild(txt);
      findingTd.appendChild(badge);

      const detailLine = document.createElement('div');
      detailLine.className = 'small text-secondary mt-1';
      detailLine.style.maxWidth = '260px';
      const threatPreview =
        Array.isArray(file.detectedThreats) && file.detectedThreats.length > 0
          ? file.detectedThreats.slice(0, 2).join(', ')
          : file.vulnerabilitySummary || 'Malicious indicators detected';
      detailLine.textContent =
        threatPreview.length > 75 ? `${threatPreview.slice(0, 72)}...` : threatPreview;
      findingTd.appendChild(detailLine);
    } else if (isSafe) {
      const total = Number(file.totalEngines || 0);
      const badge = document.createElement('span');
      badge.className = 'semantic-label semantic-low';
      badge.appendChild(createIcon('fa-solid fa-shield-check'));
      const txt = document.createElement('span');
      txt.textContent = total > 0 ? `Safe (0/${total})` : 'Safe';
      badge.appendChild(txt);
      findingTd.appendChild(badge);

      const detailLine = document.createElement('div');
      detailLine.className = 'small text-muted mt-1';
      detailLine.textContent = 'No vulnerabilities detected';
      findingTd.appendChild(detailLine);
    } else {
      const badge = document.createElement('span');
      badge.className = 'role-user';
      badge.textContent = 'Manual Record';
      findingTd.appendChild(badge);
    }
    tr.appendChild(findingTd);

    const sizeTd = document.createElement('td');
    sizeTd.className = 'font-mono-data text-secondary small';
    sizeTd.textContent = file.size || '—';
    tr.appendChild(sizeTd);

    const dateTd = document.createElement('td');
    dateTd.className = 'font-mono-data text-muted small';
    dateTd.textContent = formatDateValue(file.createdAt);
    tr.appendChild(dateTd);

    const actionTd = document.createElement('td');
    actionTd.className = 'text-end';
    const actionWrap = document.createElement('div');
    actionWrap.className = 'd-inline-flex align-items-center gap-2';

    if (isVulnerable || isSafe) {
      const viewBtn = document.createElement('button');
      viewBtn.type = 'button';
      viewBtn.className = 'btn btn-outline-light btn-sm';
      viewBtn.setAttribute('aria-label', `View report for ${file.name}`);
      viewBtn.appendChild(createIcon('fa-regular fa-eye'));
      const viewLabel = document.createElement('span');
      viewLabel.textContent = 'Report';
      viewBtn.appendChild(viewLabel);
      viewBtn.addEventListener('click', () => {
        openFileFindingModal(file);
      });
      actionWrap.appendChild(viewBtn);
    }

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-outline-danger btn-sm';
    delBtn.setAttribute('aria-label', `Delete file ${file.name}`);
    delBtn.appendChild(createIcon('fa-regular fa-trash-can'));
    delBtn.addEventListener('click', () => {
      requestDelete('files', file.id, file.name);
    });
    actionWrap.appendChild(delBtn);
    actionTd.appendChild(actionWrap);
    tr.appendChild(actionTd);

    tbody.appendChild(tr);
  }

  table.appendChild(tbody);
  tableWrap.appendChild(table);
  filesContainer.appendChild(tableWrap);
}

function renderNotes() {
  const container = byId('notesListContainer');
  const emptyEl = byId('notesEmptyState');
  if (!container || !emptyEl) return;

  container.replaceChildren();
  if (state.notes.length === 0) {
    container.classList.add('d-none');
    emptyEl.classList.remove('d-none');
    return;
  }

  emptyEl.classList.add('d-none');
  container.classList.remove('d-none');

  for (const note of state.notes) {
    const col = document.createElement('div');
    col.className = 'col-md-6 col-lg-4';

    const card = document.createElement('div');
    card.className = 'app-card h-100 d-flex flex-column justify-content-between p-3';

    const top = document.createElement('div');
    const headerRow = document.createElement('div');
    headerRow.className = 'd-flex align-items-start justify-content-between gap-2 mb-2';

    const titleEl = document.createElement('h3');
    titleEl.className = 'h6 fw-bold text-white mb-0';
    titleEl.textContent = note.title;
    headerRow.appendChild(titleEl);

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-ghost btn-sm p-1 text-secondary';
    delBtn.style.minHeight = '28px';
    delBtn.setAttribute('aria-label', `Delete note ${note.title}`);
    delBtn.appendChild(createIcon('fa-regular fa-trash-can'));
    delBtn.addEventListener('click', () => {
      requestDelete('notes', note.id, note.title);
    });
    headerRow.appendChild(delBtn);
    top.appendChild(headerRow);

    if (note.content) {
      const bodyEl = document.createElement('p');
      bodyEl.className = 'text-secondary small mb-3';
      bodyEl.style.whiteSpace = 'pre-line';
      bodyEl.textContent = note.content;
      top.appendChild(bodyEl);
    }

    const footer = document.createElement('div');
    footer.className =
      'pt-2 border-top border-secondary border-opacity-25 d-flex align-items-center justify-content-between font-mono-data text-muted';
    footer.style.fontSize = '0.75rem';
    const timeWrap = document.createElement('span');
    timeWrap.appendChild(createIcon('fa-regular fa-clock me-1'));
    const tSpan = document.createElement('span');
    tSpan.textContent = formatDateValue(note.createdAt);
    timeWrap.appendChild(tSpan);
    footer.appendChild(timeWrap);

    card.appendChild(top);
    card.appendChild(footer);
    col.appendChild(card);
    container.appendChild(col);
  }
}

function renderTeamMembers() {
  const container = byId('membersListContainer');
  const emptyEl = byId('membersEmptyState');
  if (!container || !emptyEl) return;

  container.replaceChildren();
  if (state.teamMembers.length === 0) {
    container.classList.add('d-none');
    emptyEl.classList.remove('d-none');
    return;
  }

  emptyEl.classList.add('d-none');
  container.classList.remove('d-none');

  const tableWrap = document.createElement('div');
  tableWrap.className = 'table-responsive';

  const table = document.createElement('table');
  table.className = 'table app-table align-middle mb-0';

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  ['Member', 'Role', 'Added', 'Action'].forEach((col, idx) => {
    const th = document.createElement('th');
    if (idx === 3) th.className = 'text-end';
    th.textContent = col;
    headRow.appendChild(th);
  });
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (const member of state.teamMembers) {
    const tr = document.createElement('tr');

    const nameTd = document.createElement('td');
    const nameWrap = document.createElement('div');
    nameWrap.className = 'd-flex align-items-center gap-2';
    nameWrap.appendChild(createIcon('fa-regular fa-user text-info'));
    const nameSpan = document.createElement('span');
    nameSpan.className = 'fw-semibold text-white';
    nameSpan.textContent = member.name;
    nameWrap.appendChild(nameSpan);
    nameTd.appendChild(nameWrap);
    tr.appendChild(nameTd);

    const roleTd = document.createElement('td');
    const roleBadge = document.createElement('span');
    roleBadge.className = member.role ? 'role-admin' : 'role-user';
    roleBadge.textContent = member.role || 'SOC Member';
    roleTd.appendChild(roleBadge);
    tr.appendChild(roleTd);

    const dateTd = document.createElement('td');
    dateTd.className = 'font-mono-data text-muted small';
    dateTd.textContent = formatDateValue(member.createdAt);
    tr.appendChild(dateTd);

    const actionTd = document.createElement('td');
    actionTd.className = 'text-end';
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-outline-danger btn-sm';
    delBtn.setAttribute('aria-label', `Remove member ${member.name}`);
    delBtn.appendChild(createIcon('fa-regular fa-trash-can'));
    delBtn.addEventListener('click', () => {
      requestDelete('teamMembers', member.id, member.name);
    });
    actionTd.appendChild(delBtn);
    tr.appendChild(actionTd);

    tbody.appendChild(tr);
  }

  table.appendChild(tbody);
  tableWrap.appendChild(table);
  container.appendChild(tableWrap);
}

function renderAll() {
  updateKpiCounts();
  populateFolderDropdown();
  renderFoldersAndFiles();
  renderNotes();
  renderTeamMembers();
}

function openFileFindingModal(file) {
  const nameEl = byId('findingFileName');
  const badgeEl = byId('findingStatusBadge');
  const sizeEl = byId('findingFileSize');
  const statsEl = byId('findingEngineStats');
  const shaRow = byId('findingShaRow');
  const shaEl = byId('findingSha256');
  const threatsRow = byId('findingThreatsRow');
  const threatsList = byId('findingThreatsList');
  const summaryEl = byId('findingSummaryText');

  const isVulnerable =
    file.status === 'vulnerable' ||
    file.status === 'malicious' ||
    (Number(file.maliciousCount || 0) + Number(file.suspiciousCount || 0)) > 0;

  if (nameEl) nameEl.textContent = file.name || 'sample';
  if (sizeEl) sizeEl.textContent = file.size || '—';

  const flagged = Number(file.maliciousCount || 0) + Number(file.suspiciousCount || 0);
  const total = Number(file.totalEngines || 0);
  if (statsEl) {
    statsEl.textContent =
      total > 0 ? `${flagged} flagged out of ${total} engines` : 'Multi-engine scan';
  }

  if (badgeEl) {
    badgeEl.replaceChildren();
    badgeEl.className = isVulnerable
      ? 'semantic-label semantic-critical'
      : 'semantic-label semantic-low';
    badgeEl.appendChild(
      createIcon(isVulnerable ? 'fa-solid fa-triangle-exclamation' : 'fa-solid fa-shield-check')
    );
    const labelSpan = document.createElement('span');
    labelSpan.textContent = isVulnerable ? 'VULNERABILITY FOUND' : 'SAFE';
    badgeEl.appendChild(labelSpan);
  }

  if (shaRow && shaEl) {
    if (file.sha256) {
      shaEl.textContent = file.sha256;
      shaRow.classList.remove('d-none');
    } else {
      shaRow.classList.add('d-none');
    }
  }

  if (threatsRow && threatsList) {
    threatsList.replaceChildren();
    if (Array.isArray(file.detectedThreats) && file.detectedThreats.length > 0) {
      for (const threat of file.detectedThreats) {
        const chip = document.createElement('span');
        chip.className =
          'font-mono-data small px-2 py-1 rounded border border-danger border-opacity-25 text-white';
        chip.style.backgroundColor = 'var(--bg-primary)';
        chip.textContent = threat;
        threatsList.appendChild(chip);
      }
      threatsRow.classList.remove('d-none');
    } else {
      threatsRow.classList.add('d-none');
    }
  }

  if (summaryEl) {
    summaryEl.textContent =
      file.vulnerabilitySummary ||
      (isVulnerable
        ? 'Malicious or suspicious indicators detected during multi-engine analysis.'
        : 'Safe — No malware or vulnerability signatures detected.');
  }

  const modal = getBootstrapModal('fileFindingModal');
  if (modal) modal.show();
}

function getBootstrapModal(modalId) {
  const el = byId(modalId);
  if (!el || !window.bootstrap) return null;
  return window.bootstrap.Modal.getOrCreateInstance(el);
}

function requestDelete(subcollection, docId, label) {
  state.pendingDelete = { subcollection, docId, label };
  const targetNameEl = byId('deleteWorkspaceItemName');
  const errEl = byId('deleteWorkspaceError');
  if (targetNameEl) targetNameEl.textContent = label;
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('d-none');
  }
  const modal = getBootstrapModal('deleteWorkspaceItemModal');
  if (modal) modal.show();
}

async function ensureUserProfile(user) {
  const userRef = doc(db, 'users', user.uid);
  const snap = await getDoc(userRef);
  if (!snap.exists()) {
    const profile = {
      displayName: user.displayName || (user.email ? user.email.split('@')[0] : 'Analyst'),
      email: user.email || '',
      plan: 'Pro SOC',
      createdAt: serverTimestamp(),
    };
    await setDoc(userRef, profile);
    state.plan = profile.plan;
  } else {
    state.plan = snap.data()?.plan || 'Pro SOC';
  }
  const planEl = byId('workspacePlanBadge');
  if (planEl) {
    planEl.textContent = `PLAN: ${String(state.plan).toUpperCase()}`;
    planEl.classList.remove('d-none');
  }
}

async function fetchSubcollection(uid, name) {
  const colRef = collection(db, 'users', uid, name);
  const q = query(colRef, orderBy('createdAt', 'desc'), limit(100));
  const snapshot = await getDocs(q);
  return snapshot.docs.map((d) => ({ id: d.id, ...d.data() }));
}

async function loadWorkspace(user) {
  state.uid = user.uid;
  clearWorkspaceError();
  setLoadingState(true);
  setWorkspaceActionButtonsEnabled(false);

  try {
    await ensureUserProfile(user);
    const [folders, files, notes, teamMembers] = await Promise.all([
      fetchSubcollection(user.uid, 'folders'),
      fetchSubcollection(user.uid, 'files'),
      fetchSubcollection(user.uid, 'notes'),
      fetchSubcollection(user.uid, 'teamMembers'),
    ]);

    state.folders = folders;
    state.files = files;
    state.notes = notes;
    state.teamMembers = teamMembers;

    setWorkspaceActionButtonsEnabled(true);
    renderAll();
  } catch (err) {
    console.error('[workspace] Failed to load Firestore workspace:', err);
    const code = err && err.code ? err.code : '';
    if (code === 'permission-denied') {
      showWorkspaceError(
        'Firestore access denied. Please ensure firestore.rules are deployed to your Firebase project.'
      );
    } else {
      showWorkspaceError(
        (err && err.message) || 'Unable to load workspace data from Cloud Firestore.'
      );
    }
    renderAll();
  } finally {
    setLoadingState(false);
  }
}

function setFormInlineError(errorId, message) {
  const el = byId(errorId);
  if (!el) return;
  if (message) {
    el.textContent = message;
    el.classList.remove('d-none');
  } else {
    el.textContent = '';
    el.classList.add('d-none');
  }
}

function bindModalForm({ formId, modalId, errorId, submitBtnId, loadingLabel, onSubmit }) {
  const form = byId(formId);
  const modalEl = byId(modalId);
  const submitBtn = byId(submitBtnId);
  if (!form || !modalEl || !submitBtn) return;

  const defaultHtml = submitBtn.innerHTML;

  modalEl.addEventListener('show.bs.modal', () => {
    setFormInlineError(errorId, '');
    form.querySelectorAll('.is-invalid').forEach((el) => el.classList.remove('is-invalid'));
  });

  modalEl.addEventListener('hidden.bs.modal', () => {
    form.reset();
    setFormInlineError(errorId, '');
    form.querySelectorAll('.is-invalid').forEach((el) => el.classList.remove('is-invalid'));
    submitBtn.disabled = false;
    submitBtn.innerHTML = defaultHtml;
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    setFormInlineError(errorId, '');

    if (!state.uid) {
      setFormInlineError(errorId, 'Please sign in with Firebase Authentication to save changes.');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-1" aria-hidden="true"></i> ${loadingLabel}`;

    try {
      const ok = await onSubmit(form);
      if (ok) {
        form.reset();
        const modal = getBootstrapModal(modalId);
        if (modal) modal.hide();
      }
    } catch (err) {
      console.error(`[workspace] ${formId} failed:`, err);
      setFormInlineError(errorId, (err && err.message) || 'Failed to save to Firestore.');
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = defaultHtml;
    }
  });
}

function bindDeleteModal() {
  const confirmBtn = byId('confirmDeleteWorkspaceItemBtn');
  const modalEl = byId('deleteWorkspaceItemModal');
  if (!confirmBtn || !modalEl) return;

  const defaultHtml = confirmBtn.innerHTML;

  confirmBtn.addEventListener('click', async () => {
    if (!state.uid || !state.pendingDelete) return;

    const { subcollection, docId } = state.pendingDelete;
    const errEl = byId('deleteWorkspaceError');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('d-none');
    }

    confirmBtn.disabled = true;
    confirmBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin me-1" aria-hidden="true"></i> Deleting...';

    try {
      await deleteDoc(doc(db, 'users', state.uid, subcollection, docId));

      if (subcollection === 'folders') {
        state.folders = state.folders.filter((f) => f.id !== docId);
        if (state.activeFolderFilter === docId) {
          state.activeFolderFilter = 'ALL';
        }
      } else if (subcollection === 'files') {
        state.files = state.files.filter((f) => f.id !== docId);
      } else if (subcollection === 'notes') {
        state.notes = state.notes.filter((n) => n.id !== docId);
      } else if (subcollection === 'teamMembers') {
        state.teamMembers = state.teamMembers.filter((m) => m.id !== docId);
      }

      state.pendingDelete = null;
      renderAll();
      const modal = getBootstrapModal('deleteWorkspaceItemModal');
      if (modal) modal.hide();
    } catch (err) {
      if (errEl) {
        errEl.textContent = (err && err.message) || 'Failed to delete item.';
        errEl.classList.remove('d-none');
      }
    } finally {
      confirmBtn.disabled = false;
      confirmBtn.innerHTML = defaultHtml;
    }
  });

  modalEl.addEventListener('hidden.bs.modal', () => {
    state.pendingDelete = null;
    confirmBtn.disabled = false;
    confirmBtn.innerHTML = defaultHtml;
  });
}

function initForms() {
  bindModalForm({
    formId: 'newFolderForm',
    modalId: 'newFolderModal',
    errorId: 'newFolderError',
    submitBtnId: 'createFolderSubmitBtn',
    loadingLabel: 'Creating...',
    onSubmit: async () => {
      const input = byId('folderNameInput');
      const name = input ? input.value.trim() : '';
      if (!name || name.length > 80) {
        if (input) input.classList.add('is-invalid');
        setFormInlineError(
          'newFolderError',
          !name ? 'Folder name is required.' : 'Folder name must be 80 characters or fewer.'
        );
        return false;
      }
      if (input) input.classList.remove('is-invalid');

      const docRef = await addDoc(collection(db, 'users', state.uid, 'folders'), {
        name,
        createdAt: serverTimestamp(),
      });

      state.folders.unshift({ id: docRef.id, name, createdAt: new Date() });
      renderAll();
      return true;
    },
  });

  bindModalForm({
    formId: 'addFileForm',
    modalId: 'addFileModal',
    errorId: 'addFileError',
    submitBtnId: 'createFileSubmitBtn',
    loadingLabel: 'Saving...',
    onSubmit: async () => {
      const nameInput = byId('fileNameInput');
      const folderSelect = byId('fileFolderInput');
      const sizeInput = byId('fileSizeInput');

      const name = nameInput ? nameInput.value.trim() : '';
      const folderId = folderSelect && folderSelect.value ? folderSelect.value : null;
      const formattedSize = formatFileSizeInput(sizeInput ? sizeInput.value : '');

      if (!name || name.length > 160) {
        if (nameInput) nameInput.classList.add('is-invalid');
        setFormInlineError(
          'addFileError',
          !name ? 'File name is required.' : 'File name must be 160 characters or fewer.'
        );
        return false;
      }
      if (nameInput) nameInput.classList.remove('is-invalid');

      if (!formattedSize || formattedSize.length > 32) {
        if (sizeInput) sizeInput.classList.add('is-invalid');
        setFormInlineError(
          'addFileError',
          'Please enter a valid file size (e.g. 1.4 MB or 24576).'
        );
        return false;
      }
      if (sizeInput) sizeInput.classList.remove('is-invalid');

      const docRef = await addDoc(collection(db, 'users', state.uid, 'files'), {
        name,
        folderId,
        size: formattedSize,
        createdAt: serverTimestamp(),
      });

      state.files.unshift({
        id: docRef.id,
        name,
        folderId,
        size: formattedSize,
        createdAt: new Date(),
      });
      renderAll();
      return true;
    },
  });

  bindModalForm({
    formId: 'newNoteForm',
    modalId: 'newNoteModal',
    errorId: 'newNoteError',
    submitBtnId: 'createNoteSubmitBtn',
    loadingLabel: 'Saving...',
    onSubmit: async () => {
      const titleInput = byId('noteTitleInput');
      const contentInput = byId('noteContentInput');
      const title = titleInput ? titleInput.value.trim() : '';
      const content = contentInput ? contentInput.value.trim() : '';

      if (!title || title.length > 140) {
        if (titleInput) titleInput.classList.add('is-invalid');
        setFormInlineError(
          'newNoteError',
          !title ? 'Note title is required.' : 'Note title must be 140 characters or fewer.'
        );
        return false;
      }
      if (titleInput) titleInput.classList.remove('is-invalid');

      const payload = {
        title,
        content: content || null,
        createdAt: serverTimestamp(),
      };

      const docRef = await addDoc(collection(db, 'users', state.uid, 'notes'), payload);
      state.notes.unshift({
        id: docRef.id,
        title,
        content: content || null,
        createdAt: new Date(),
      });
      renderAll();
      return true;
    },
  });

  bindModalForm({
    formId: 'addMemberForm',
    modalId: 'addMemberModal',
    errorId: 'addMemberError',
    submitBtnId: 'createMemberSubmitBtn',
    loadingLabel: 'Adding...',
    onSubmit: async () => {
      const nameInput = byId('memberNameInput');
      const roleInput = byId('memberRoleInput');
      const name = nameInput ? nameInput.value.trim() : '';
      const role = roleInput ? roleInput.value.trim() : '';

      if (!name || name.length > 100) {
        if (nameInput) nameInput.classList.add('is-invalid');
        setFormInlineError(
          'addMemberError',
          !name ? 'Member name is required.' : 'Member name must be 100 characters or fewer.'
        );
        return false;
      }
      if (nameInput) nameInput.classList.remove('is-invalid');

      const payload = {
        name,
        role: role || null,
        createdAt: serverTimestamp(),
      };

      const docRef = await addDoc(collection(db, 'users', state.uid, 'teamMembers'), payload);
      state.teamMembers.unshift({
        id: docRef.id,
        name,
        role: role || null,
        createdAt: new Date(),
      });
      renderAll();
      return true;
    },
  });

  bindDeleteModal();
}

async function saveLatestScanRecordIfPresent(uid) {
  const dataEl = byId('latestScanRecordData');
  if (!dataEl || !dataEl.textContent) return;

  let record = null;
  try {
    record = JSON.parse(dataEl.textContent);
  } catch {
    return;
  }
  if (!record || !record.scanToken || !record.name) return;

  const storageKey = `vg_saved_scan_${record.scanToken}`;
  const validFolder =
    record.folderId && state.folders.find((f) => f.id === record.folderId)
      ? state.folders.find((f) => f.id === record.folderId)
      : null;
  const folderId = validFolder ? validFolder.id : null;

  const badgeEl = byId('scanSavedStatusBadge');
  const showSavedBadge = (folderObj) => {
    if (!badgeEl) return;
    badgeEl.replaceChildren();
    badgeEl.appendChild(createIcon('fa-solid fa-folder-check'));
    const span = document.createElement('span');
    span.textContent = folderObj
      ? `Saved to My Files · ${folderObj.name}`
      : 'Saved to My Files';
    badgeEl.appendChild(span);
    badgeEl.classList.remove('d-none');
  };

  try {
    if (window.sessionStorage && window.sessionStorage.getItem(storageKey)) {
      showSavedBadge(validFolder);
      return;
    }
  } catch {
    // Ignore sessionStorage restrictions
  }

  const formattedSize = formatFileSizeInput(String(record.sizeBytes ?? '')) || '0 B';
  const payload = {
    name: record.name,
    folderId,
    size: formattedSize,
    sha256: record.sha256 || null,
    status: record.status || 'safe',
    maliciousCount: Number(record.malicious || 0),
    suspiciousCount: Number(record.suspicious || 0),
    totalEngines: Number(record.totalEngines || 0),
    detectedThreats: Array.isArray(record.detectedThreats) ? record.detectedThreats : [],
    vulnerabilitySummary: record.summary || '',
    createdAt: serverTimestamp(),
  };

  try {
    const docRef = await addDoc(collection(db, 'users', uid, 'files'), payload);
    try {
      if (window.sessionStorage) {
        window.sessionStorage.setItem(storageKey, docRef.id);
      }
    } catch {
      // Ignore sessionStorage restrictions
    }

    state.files.unshift({
      id: docRef.id,
      ...payload,
      createdAt: new Date(),
    });
    if (folderId) {
      state.activeFolderFilter = folderId;
    }
    renderAll();
    showSavedBadge(validFolder);
  } catch (err) {
    console.error('[workspace] Failed to auto-save scan result to My Files:', err);
  }
}

function initWorkspace() {
  initForms();

  const authNotice = byId('workspaceAuthNotice');
  onAuthStateChanged(auth, async (user) => {
    if (!user || !user.emailVerified) {
      state.uid = null;
      state.folders = [];
      state.files = [];
      state.notes = [];
      state.teamMembers = [];
      setLoadingState(false);
      setWorkspaceActionButtonsEnabled(false);
      if (authNotice) authNotice.classList.remove('d-none');
      renderAll();
      return;
    }

    if (authNotice) authNotice.classList.add('d-none');
    await loadWorkspace(user);
    await saveLatestScanRecordIfPresent(user.uid);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initWorkspace);
} else {
  initWorkspace();
}
