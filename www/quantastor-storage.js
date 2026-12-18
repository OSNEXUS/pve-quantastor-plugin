/*
 * QuantaStor storage plugin UI for Proxmox VE.
 *
 * Loaded via /pve2/js/quantastor-storage.js, injected into
 * /usr/share/pve-manager/index.html.tpl by the package postinst.
 *
 * Registers 'quantastor' in PVE.Utils.storageSchema so the type appears in
 * the Add Storage menu and has a dedicated edit dialog.
 */

PVE.Utils.storageSchema.quantastor = {
    name: 'QuantaStor',
    ipanel: 'QuantaStorInputPanel',
    faIcon: 'building',
    backups: false,
};

Ext.define('PVE.storage.QuantaStorInputPanel', {
    extend: 'PVE.panel.StorageBase',

    onGetValues: function(values) {
	let me = this;

	if (me.isCreate) {
	    values.api_host = (values.api_host || '').trim();
	    values.username = (values.username || 'admin').trim();
	}

	if (!values.password) {
	    delete values.password;
	}

	// Optional; an empty prefix means none.
	if (me.isCreate && !values.volume_prefix) {
	    delete values.volume_prefix;
	}

	if (values.portal === '') {
	    delete values.portal;
	    if (!me.isCreate) {
		values.delete = values.delete ? values.delete + ',portal' : 'portal';
	    }
	}

	// iSCSI is the plugin default; keep storage.cfg minimal for the common case.
	if (values.transport === 'iscsi') {
	    delete values.transport;
	}

	return me.callParent([values]);
    },

    // Auto-fill the storage ID field with the first available qs-storage-N.
    autoFillStorageId: function() {
	let me = this;
	if (!me.isCreate) return;

	Proxmox.Utils.API2Request({
	    url: '/storage',
	    method: 'GET',
	    failure: function() { /* silently skip if storage list unavailable */ },
	    success: function(response) {
		if (me.destroyed || me.destroying) {
		    return;
		}
		let existing = {};
		(response.result.data || []).forEach(function(s) {
		    existing[s.storage] = true;
		});

		let n = 1;
		while (existing['qs-storage-' + n]) n++;
		let suggestedId = 'qs-storage-' + n;

		let idField = me.down('field[name=storage]');
		if (idField && !idField.getValue()) {
		    idField.setValue(suggestedId);
		}
	    },
	});
    },

    // Scan the QuantaStor appliance and populate the pool dropdown.
    scanPools: function() {
	let me = this;

	let apiHost  = (me.down('field[name=api_host]').getValue() || '').trim();
	let username = (me.down('field[name=username]').getValue() || 'admin').trim();
	let password = me.down('field[name=password]').getValue();
	let sslVerify = me.down('field[name=ssl_verify]').getValue() ? 1 : 0;
	let poolCombo = me.down('combobox[name=pool_id]');

	if (!apiHost) {
	    Ext.Msg.alert(gettext('Error'), gettext('Enter API Host before scanning.'));
	    return;
	}
	if (!password) {
	    Ext.Msg.alert(gettext('Error'), gettext('Enter Password before scanning.'));
	    return;
	}

	// Guard against overlapping scans (e.g. rapid double-click): a second
	// in-flight request can race the first's loadData/setValue and leave the
	// combo referencing a dropped record.
	if (me.scanInFlight) {
	    return;
	}
	me.scanInFlight = true;
	poolCombo.setLoading(true);

	let node = Proxmox.NodeName || 'localhost';

	Proxmox.Utils.API2Request({
	    url: '/nodes/' + node + '/scan/quantastor',
	    method: 'POST',
	    timeout: 60000,
	    params: {
		api_host:   apiHost,
		username:   username,
		password:   password,
		ssl_verify: sslVerify,
	    },
	    failure: function(response) {
		if (me.destroyed || me.destroying) {
		    return;
		}
		me.scanInFlight = false;
		poolCombo.setLoading(false);
		let msg = response.htmlStatus || gettext('Scan failed. Check API Host and credentials.');
		Ext.Msg.alert(gettext('Scan Failed'), msg);
	    },
	    success: function(response) {
		if (me.destroyed || me.destroying) {
		    return;
		}
		me.scanInFlight = false;
		poolCombo.setLoading(false);
		let pools = response.result.data || [];
		if (!pools.length) {
		    poolCombo.getStore().removeAll();
		    poolCombo.clearValue();
		    Ext.Msg.alert(gettext('No Pools Found'),
			gettext('Connected to QuantaStor but no active pools were found.'));
		    return;
		}
		let store = poolCombo.getStore();
		store.loadData(pools.map(function(p) {
		    return { name: p.name, id: p.id, status: p.status };
		}));
		// Pre-select if only one pool; expand dropdown when multiple pools are returned.
		if (pools.length === 1) {
		    poolCombo.setValue(pools[0].name);
		} else {
		    poolCombo.clearValue();
		    poolCombo.expand();
		}
	    },
	});
    },

    initComponent: function() {
	let me = this;

	me.column1 = [
	    {
		xtype: me.isCreate ? 'textfield' : 'displayfield',
		htmlEncode: true,
		name: 'api_host',
		value: '',
		fieldLabel: gettext('API Host'),
		allowBlank: false,
	    },
	    {
		xtype: me.isCreate ? 'textfield' : 'displayfield',
		htmlEncode: true,
		name: 'username',
		value: 'admin',
		fieldLabel: gettext('Username'),
		allowBlank: false,
	    },
	    {
		xtype: 'textfield',
		inputType: 'password',
		name: 'password',
		value: '',
		fieldLabel: gettext('Password'),
		emptyText: me.isCreate
		    ? gettext('password, or QSAPPTKN:<token> with an app key as username')
		    : gettext('Unchanged'),
		submitEmptyText: false,
		allowBlank: !me.isCreate,
	    },
	    {
		// Pool field: combobox with Scan trigger on create; displayfield on edit.
		xtype: me.isCreate ? 'combobox' : 'displayfield',
		htmlEncode: true,
		name: 'pool_id',
		fieldLabel: gettext('Pool'),
		allowBlank: false,
		editable: true,
		forceSelection: false,
		valueField: 'name',
		displayField: 'name',
		queryMode: 'local',
		listConfig: {
		    itemTpl: '{name:htmlEncode}',
		},
		store: {
		    fields: ['name', 'id', 'status'],
		    data: [],
		},
		emptyText: me.isCreate ? gettext('Enter pool name or click Scan') : '',
		triggers: me.isCreate ? {
		    scan: {
			cls: 'x-form-search-trigger',
			tooltip: gettext('Scan QuantaStor for pools'),
			handler: function() {
			    me.scanPools();
			},
		    },
		} : undefined,
	    },
	];

	me.column2 = [
	    {
		xtype: 'pveContentTypeSelector',
		name: 'content',
		// Match RBDInputPanel: multi-select with both types preselected —
		// without multiSelect the dropdown forces an either/or choice.
		value: ['images', 'rootdir'],
		multiSelect: true,
		cts: ['images', 'rootdir'],
		fieldLabel: gettext('Content'),
		allowBlank: false,
	    },
	];

	me.advancedColumn1 = [
	    {
		// Fixed after creation (options() marks it fixed), so display-only on edit.
		xtype: me.isCreate ? 'proxmoxKVComboBox' : 'displayfield',
		name: 'transport',
		value: 'iscsi',
		deleteEmpty: false,
		fieldLabel: gettext('Transport'),
		comboItems: [
		    ['iscsi', 'iSCSI'],
		    ['fc', gettext('Fibre Channel')],
		],
	    },
	    {
		xtype: 'textfield',
		name: 'portal',
		value: '',
		fieldLabel: gettext('iSCSI Portal'),
		emptyText: gettext('defaults to API Host; unused for Fibre Channel'),
		allowBlank: true,
	    },
	    {
		// Set only on add: changing it would orphan existing volumes.
		xtype: me.isCreate ? 'textfield' : 'displayfield',
		htmlEncode: true,
		name: 'volume_prefix',
		value: '',
		fieldLabel: gettext('Volume Prefix'),
		emptyText: gettext('none (one pool per cluster)'),
		regex: /^(?!(?:base|basevol|vm|subvol)-\d)(?!.*(?:base|basevol|vm|subvol)-\d+-)(?!.*template-$)[A-Za-z0-9][A-Za-z0-9_.-]*$/,
		maxLength: 32,
		allowBlank: true,
	    },
	    {
		xtype: 'proxmoxcheckbox',
		name: 'multipath',
		uncheckedValue: 0,
		defaultValue: 0,
		fieldLabel: gettext('Multipath'),
	    },
	];

	me.advancedColumn2 = [
	    {
		xtype: 'proxmoxcheckbox',
		name: 'ssl_verify',
		uncheckedValue: 0,
		defaultValue: 0,
		fieldLabel: gettext('SSL Verify'),
	    },
	];

	me.callParent();

	if (me.isCreate) {
	    me.autoFillStorageId();
	}
    },
});
