// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/quantummigrationdialog.h>

#include <policy/feerate.h>
#include <policy/policy.h>
#include <qt/bitcoinunits.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/walletmodel.h>
#include <util/translation.h>

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>

QuantumMigrationDialog::QuantumMigrationDialog(WalletModel* model, QWidget* parent)
    : QDialog(parent, GUIUtil::dialog_flags),
      m_model(model)
{
    assert(m_model);
    setWindowTitle(tr("Migrate to Quantum-Safe (P2WPQH)"));
    resize(780, 560);

    auto* main_layout = new QVBoxLayout(this);
    main_layout->setSpacing(10);

    auto* intro = new QLabel(
        tr("Sweep legacy ECDSA/Schnorr outputs into freshly derived post-quantum "
           "<b>P2WPQH</b> (witness v2, <code>SLH-DSA-SHA2-128s</code>) addresses. "
           "Each transaction batch stays within 400,000 WU and pays to a distinct "
           "fresh receiving address (zero address reuse)."),
        this);
    intro->setWordWrap(true);
    main_layout->addWidget(intro);

    m_banner_label = new QLabel(this);
    m_banner_label->setWordWrap(true);
    m_banner_label->setMargin(8);
    m_banner_label->setVisible(false);
    main_layout->addWidget(m_banner_label);

    // Status summary card
    auto* status_box = new QGroupBox(tr("Wallet Quantum-Safety Status"), this);
    auto* status_form = new QFormLayout(status_box);
    status_form->setLabelAlignment(Qt::AlignLeft);

    m_pq_value_label = new QLabel(this);
    m_exposed_value_label = new QLabel(this);
    m_hashed_value_label = new QLabel(this);
    m_remaining_value_label = new QLabel(this);
    m_pq_value_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_exposed_value_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_hashed_value_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_remaining_value_label->setTextInteractionFlags(Qt::TextSelectableByMouse);

    status_form->addRow(tr("Quantum-safe (P2WPQH):"), m_pq_value_label);
    status_form->addRow(tr("Legacy exposed (highest priority):"), m_exposed_value_label);
    status_form->addRow(tr("Legacy hashed (unspent pubkey hash):"), m_hashed_value_label);
    status_form->addRow(tr("Total remaining legacy:"), m_remaining_value_label);

    m_caveat_label = new QLabel(
        tr("<small>Note: Exposed balance is a lower bound based on this wallet's known history. "
           "Addresses spent externally or from a leaked xpub may also be exposed.</small>"),
        this);
    m_caveat_label->setWordWrap(true);
    status_form->addRow(m_caveat_label);
    main_layout->addWidget(status_box);

    // Controls
    auto* ctrl_box = new QGroupBox(tr("Migration Options"), this);
    auto* ctrl_layout = new QHBoxLayout(ctrl_box);

    ctrl_layout->addWidget(new QLabel(tr("Mode:"), this));
    m_mode_combo = new QComboBox(this);
    m_mode_combo->addItem(tr("Exposed outputs first (Recommended)"), QStringLiteral("exposed_first"));
    m_mode_combo->addItem(tr("All legacy outputs (exposed batches first)"), QStringLiteral("all"));
    m_mode_combo->addItem(tr("Hashed outputs only"), QStringLiteral("hashed_only"));
    ctrl_layout->addWidget(m_mode_combo, 1);

    m_custom_fee_check = new QCheckBox(tr("Custom fee (sat/vB):"), this);
    ctrl_layout->addWidget(m_custom_fee_check);

    m_fee_rate_spin = new QDoubleSpinBox(this);
    m_fee_rate_spin->setDecimals(2);
    m_fee_rate_spin->setRange(0.10, 100000.00);
    m_fee_rate_spin->setSingleStep(1.0);
    m_fee_rate_spin->setValue(1.00);
    m_fee_rate_spin->setEnabled(false);
    ctrl_layout->addWidget(m_fee_rate_spin);

    m_refresh_button = new QPushButton(tr("Refresh Preview"), this);
    ctrl_layout->addWidget(m_refresh_button);
    main_layout->addWidget(ctrl_box);

    // Batch preview / result table
    m_batches_table = new QTableWidget(0, 8, this);
    m_batches_table->setHorizontalHeaderLabels({
        tr("#"),
        tr("Class"),
        tr("Inputs"),
        tr("Input Value"),
        tr("Fee"),
        tr("Output Value"),
        tr("Weight (WU)"),
        tr("Destination / TXID"),
    });
    m_batches_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_batches_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_batches_table->setAlternatingRowColors(true);
    m_batches_table->verticalHeader()->setVisible(false);
    m_batches_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_batches_table->horizontalHeader()->setStretchLastSection(true);
    main_layout->addWidget(m_batches_table, 1);

    m_summary_label = new QLabel(this);
    m_summary_label->setWordWrap(true);
    m_summary_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    main_layout->addWidget(m_summary_label);

    // Action buttons
    auto* btn_layout = new QHBoxLayout();
    m_copy_txids_button = new QPushButton(tr("Copy TXIDs"), this);
    m_copy_txids_button->setVisible(false);
    btn_layout->addWidget(m_copy_txids_button);
    btn_layout->addStretch(1);

    m_migrate_button = new QPushButton(tr("Migrate Now…"), this);
    m_migrate_button->setDefault(false);
    btn_layout->addWidget(m_migrate_button);

    m_close_button = new QPushButton(tr("Close"), this);
    btn_layout->addWidget(m_close_button);
    main_layout->addLayout(btn_layout);

    connect(m_mode_combo, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int) {
        m_showing_broadcast_result = false;
        updatePreview();
    });
    connect(m_custom_fee_check, &QCheckBox::toggled, this, [this](bool checked) {
        m_fee_rate_spin->setEnabled(checked);
        m_showing_broadcast_result = false;
        updatePreview();
    });
    connect(m_fee_rate_spin, qOverload<double>(&QDoubleSpinBox::valueChanged), this, [this](double) {
        if (m_custom_fee_check->isChecked()) {
            m_showing_broadcast_result = false;
            updatePreview();
        }
    });
    connect(m_refresh_button, &QPushButton::clicked, this, &QuantumMigrationDialog::refreshStatusAndPreview);
    connect(m_migrate_button, &QPushButton::clicked, this, &QuantumMigrationDialog::executeMigration);
    connect(m_copy_txids_button, &QPushButton::clicked, this, &QuantumMigrationDialog::copyBroadcastTxids);
    connect(m_close_button, &QPushButton::clicked, this, &QDialog::accept);

    refreshStatusAndPreview();
}

std::string QuantumMigrationDialog::selectedMode() const
{
    return m_mode_combo->currentData().toString().toStdString();
}

std::optional<CFeeRate> QuantumMigrationDialog::selectedFeeRate() const
{
    if (!m_custom_fee_check->isChecked()) {
        return std::nullopt;
    }
    const CAmount sat_per_kvb = static_cast<CAmount>(std::llround(m_fee_rate_spin->value() * 1000.0));
    return CFeeRate{std::max<CAmount>(1, sat_per_kvb)};
}

void QuantumMigrationDialog::refreshStatusAndPreview()
{
    m_showing_broadcast_result = false;
    m_broadcast_txids.clear();
    m_copy_txids_button->setVisible(false);

    m_status = m_model->wallet().getQuantumMigrationStatus();
    const BitcoinUnit unit = m_model->getOptionsModel() ? m_model->getOptionsModel()->getDisplayUnit() : BitcoinUnit::BTC;
    const auto fmt = [unit](CAmount amt, int64_t count) {
        return tr("%1 (%2 UTXO(s))")
            .arg(BitcoinUnits::formatWithUnit(unit, amt, false, BitcoinUnits::SeparatorStyle::ALWAYS))
            .arg(count);
    };

    m_pq_value_label->setText(fmt(m_status.pq_balance, m_status.pq_utxo_count));
    m_exposed_value_label->setText(fmt(m_status.legacy_exposed_balance, m_status.legacy_exposed_utxo_count));
    m_hashed_value_label->setText(fmt(m_status.legacy_hashed_balance, m_status.legacy_hashed_utxo_count));
    m_remaining_value_label->setText(
        fmt(m_status.remaining_legacy_balance,
            m_status.legacy_exposed_utxo_count + m_status.legacy_hashed_utxo_count));

    // Round minimum fee rate UP to 2 decimals so QDoubleSpinBox never rounds below min_fee_rate (P3-L2).
    const double min_sat_vb = std::max(0.10, std::ceil(m_status.min_fee_rate_sat_vb * 100.0) / 100.0);
    m_fee_rate_spin->blockSignals(true);
    m_fee_rate_spin->setMinimum(min_sat_vb);
    if (m_fee_rate_spin->value() < min_sat_vb || !m_custom_fee_check->isChecked()) {
        m_fee_rate_spin->setValue(min_sat_vb);
    }
    m_fee_rate_spin->blockSignals(false);

    if (!m_initialized_mode) {
        m_initialized_mode = true;
        m_mode_combo->blockSignals(true);
        // Pre-select "exposed_first" when exposed UTXOs exist, otherwise "all".
        m_mode_combo->setCurrentIndex(m_status.legacy_exposed_balance > 0 ? 0 : 1);
        m_mode_combo->blockSignals(false);
    }

    if (!m_status.migration_enabled) {
        m_banner_label->setStyleSheet(QStringLiteral("QLabel { background-color: #E8ECF2; color: #1A1A1A; border: 1px solid #B0BEC5; border-radius: 4px; }"));
        m_banner_label->setText(tr("<b>Not yet active:</b> Post-quantum P2WPQH (witness v2) has not activated on this chain yet. No migration transactions can be broadcast until activation."));
        m_banner_label->setVisible(true);
    } else if (m_status.private_keys_disabled) {
        m_banner_label->setStyleSheet(QStringLiteral("QLabel { background-color: #E8ECF2; color: #1A1A1A; border: 1px solid #B0BEC5; border-radius: 4px; }"));
        m_banner_label->setText(tr("<b>Watch-only wallet:</b> Private keys are disabled for this wallet. Use PSBT / hardware signing or a full descriptor wallet to migrate funds."));
        m_banner_label->setVisible(true);
    } else if (!m_status.is_descriptor_wallet) {
        m_banner_label->setStyleSheet(QStringLiteral("QLabel { background-color: #FDEBD0; color: #1A1A1A; border: 1px solid #D68910; border-radius: 4px; }"));
        m_banner_label->setText(tr("<b>Legacy wallet detected:</b> Post-quantum <code>wpq()</code> keys require a descriptor wallet. Upgrade first via <b>File → Migrate Wallet</b> (or RPC <code>migratewallet</code>), back up your descriptors, then reopen this dialog."));
        m_banner_label->setVisible(true);
    } else if (m_status.remaining_legacy_balance == 0) {
        m_banner_label->setStyleSheet(QStringLiteral("QLabel { background-color: #D4EFDF; color: #145A32; border: 1px solid #27AE60; border-radius: 4px; }"));
        m_banner_label->setText(tr("<b>Quantum-safe:</b> All wallet outputs are already stored in P2WPQH (witness v2) addresses (or the wallet balance is zero)."));
        m_banner_label->setVisible(true);
    } else if (m_status.legacy_exposed_balance > 0) {
        m_banner_label->setStyleSheet(QStringLiteral("QLabel { background-color: #FDEBD0; color: #1A1A1A; border: 1px solid #D68910; border-radius: 4px; }"));
        m_banner_label->setText(tr("<b>Action recommended:</b> This wallet holds exposed legacy outputs whose public keys are visible on-chain (P2PK, bare multisig, Taproot, or reused addresses). Migrate exposed outputs first."));
        m_banner_label->setVisible(true);
    } else {
        m_banner_label->setVisible(false);
    }

    updatePreview();
}

void QuantumMigrationDialog::updatePreview()
{
    m_has_valid_preview = false;
    m_batches_table->setRowCount(0);

    const bool eligible = m_status.migration_enabled && m_status.is_descriptor_wallet && !m_status.private_keys_disabled;
    m_mode_combo->setEnabled(eligible);
    m_custom_fee_check->setEnabled(eligible);
    m_fee_rate_spin->setEnabled(eligible && m_custom_fee_check->isChecked());

    if (!eligible) {
        m_summary_label->setText(QString::fromStdString(m_status.recommended_next_action));
        updateActionButtons();
        return;
    }

    auto res = m_model->wallet().migrateToPQ(
        selectedMode(),
        /*dry_run=*/true,
        selectedFeeRate(),
        int64_t{MAX_STANDARD_TX_WEIGHT});

    if (!res) {
        m_summary_label->setText(tr("<span style='color:#B00020;'>Preview error: %1</span>")
                                     .arg(QString::fromStdString(util::ErrorString(res).original).toHtmlEscaped()));
        updateActionButtons();
        return;
    }

    m_last_preview = *res;
    m_has_valid_preview = true;
    populateTable(m_last_preview);
    updateActionButtons();
}

void QuantumMigrationDialog::populateTable(const interfaces::QuantumMigrationResult& res)
{
    const BitcoinUnit unit = m_model->getOptionsModel() ? m_model->getOptionsModel()->getDisplayUnit() : BitcoinUnit::BTC;
    m_batches_table->setRowCount(static_cast<int>(res.batches.size()));

    for (size_t i = 0; i < res.batches.size(); ++i) {
        const auto& b = res.batches[i];
        const int row = static_cast<int>(i);
        m_batches_table->setItem(row, 0, new QTableWidgetItem(QString::number(row + 1)));
        m_batches_table->setItem(row, 1, new QTableWidgetItem(QString::fromStdString(b.exposure_class)));
        m_batches_table->setItem(row, 2, new QTableWidgetItem(QString::number(b.input_count)));
        m_batches_table->setItem(row, 3, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, b.input_value, false, BitcoinUnits::SeparatorStyle::ALWAYS)));
        m_batches_table->setItem(row, 4, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, b.fee, false, BitcoinUnits::SeparatorStyle::ALWAYS)));
        m_batches_table->setItem(row, 5, new QTableWidgetItem(BitcoinUnits::formatWithUnit(unit, b.output_value, false, BitcoinUnits::SeparatorStyle::ALWAYS)));
        m_batches_table->setItem(row, 6, new QTableWidgetItem(QString::number(b.weight)));

        QString detail;
        if (b.txid.has_value()) {
            detail = tr("%1  [txid: %2]")
                         .arg(QString::fromStdString(b.destination.value_or("")),
                              QString::fromStdString(*b.txid));
        } else {
            detail = tr("(fresh P2WPQH address on broadcast)");
        }
        auto* detail_item = new QTableWidgetItem(detail);
        if (b.txid.has_value()) {
            detail_item->setToolTip(QString::fromStdString(*b.txid));
        }
        m_batches_table->setItem(row, 7, detail_item);
    }

    if (res.tx_count == 0) {
        if (res.skipped_dust_inputs > 0) {
            m_summary_label->setText(tr("No executable batches for this mode (%1 dust input(s) skipped because value would not cover fees + dust threshold).").arg(res.skipped_dust_inputs));
        } else if (m_status.remaining_legacy_balance > 0) {
            m_summary_label->setText(tr("No confirmed, unlocked legacy outputs match the selected mode. Try switching mode or wait for immature/pending outputs to confirm."));
        } else {
            m_summary_label->setText(tr("Nothing to migrate."));
        }
        return;
    }

    const QString prefix = res.dry_run ? tr("<b>Preview (dry run):</b>") : tr("<b>Broadcast complete:</b>");
    m_summary_label->setText(
        tr("%1 %2 batch transaction(s) · %3 input(s) · Total input %4 · %5 fee %6 (%7 sat/vB) · Arriving in P2WPQH: %8%9")
            .arg(prefix)
            .arg(res.tx_count)
            .arg(res.total_inputs)
            .arg(BitcoinUnits::formatWithUnit(unit, res.total_input_value, false, BitcoinUnits::SeparatorStyle::ALWAYS))
            .arg(res.dry_run ? tr("Estimated") : tr("Actual"))
            .arg(BitcoinUnits::formatWithUnit(unit, res.total_fee, false, BitcoinUnits::SeparatorStyle::ALWAYS))
            .arg(QString::number(res.fee_rate_sat_vb, 'f', 2))
            .arg(BitcoinUnits::formatWithUnit(unit, res.total_output_value, false, BitcoinUnits::SeparatorStyle::ALWAYS))
            .arg(res.skipped_dust_inputs > 0 ? tr(" · %1 dust input(s) skipped").arg(res.skipped_dust_inputs) : QString{}));
}

void QuantumMigrationDialog::updateActionButtons()
{
    const bool can_migrate = m_has_valid_preview && !m_showing_broadcast_result && m_last_preview.tx_count > 0 &&
                             m_status.migration_enabled && m_status.is_descriptor_wallet && !m_status.private_keys_disabled;
    m_migrate_button->setEnabled(can_migrate);
}

void QuantumMigrationDialog::executeMigration()
{
    if (!m_has_valid_preview || m_last_preview.tx_count <= 0) {
        return;
    }

    const BitcoinUnit unit = m_model->getOptionsModel() ? m_model->getOptionsModel()->getDisplayUnit() : BitcoinUnit::BTC;
    if (!m_status.has_pq_descriptors) {
        const auto backup_ack = QMessageBox::warning(
            this,
            tr("New Post-Quantum Seed Backup Required"),
            tr("This wallet does not yet have post-quantum (<code>wpq()</code>) keys.<br><br>"
               "Continuing will generate a <b>brand-new random post-quantum seed root</b> and sweep "
               "your legacy coins into it. <b>Earlier wallet backups will NOT recover these funds.</b><br><br>"
               "Do you understand that you MUST create a fresh wallet backup (<b>File → Backup Wallet</b>) "
               "immediately after migration completes?"),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel);
        if (backup_ack != QMessageBox::Yes) {
            return;
        }
    }

    const QString confirm_text = tr(
        "Sign and broadcast <b>%1</b> migration transaction(s) sweeping <b>%2</b> legacy input(s)?<br><br>"
        "Total input value: <b>%3</b><br>"
        "Estimated total fee: <b>%4</b> (%5 sat/vB)<br>"
        "Arriving in fresh P2WPQH addresses: <b>%6</b><br><br>"
        "Note: Marscoin does not support Replace-By-Fee (RBF); broadcast transactions are final.")
        .arg(m_last_preview.tx_count)
        .arg(m_last_preview.total_inputs)
        .arg(BitcoinUnits::formatWithUnit(unit, m_last_preview.total_input_value, false, BitcoinUnits::SeparatorStyle::ALWAYS))
        .arg(BitcoinUnits::formatWithUnit(unit, m_last_preview.total_fee, false, BitcoinUnits::SeparatorStyle::ALWAYS))
        .arg(QString::number(m_last_preview.fee_rate_sat_vb, 'f', 2))
        .arg(BitcoinUnits::formatWithUnit(unit, m_last_preview.total_output_value, false, BitcoinUnits::SeparatorStyle::ALWAYS));

    const auto reply = QMessageBox::question(
        this,
        tr("Confirm Quantum-Safe Migration"),
        confirm_text,
        QMessageBox::Yes | QMessageBox::Cancel,
        QMessageBox::Cancel);
    if (reply != QMessageBox::Yes) {
        return;
    }

    WalletModel::UnlockContext unlock_ctx(m_model->requestUnlock());
    if (!unlock_ctx.isValid()) {
        return;
    }

    // Re-verify dry-run right after unlock to guard against UTXO/fee-rate TOCTOU drift
    // before irreversible (no-RBF) broadcast (P3-L2).
    const std::string mode = selectedMode();
    const std::optional<CFeeRate> pinned_rate = selectedFeeRate();
    const auto recheck = m_model->wallet().migrateToPQ(mode, /*dry_run=*/true, pinned_rate, int64_t{MAX_STANDARD_TX_WEIGHT});
    if (!recheck ||
        recheck->total_inputs != m_last_preview.total_inputs ||
        recheck->total_input_value != m_last_preview.total_input_value ||
        recheck->total_fee > m_last_preview.total_fee) {
        QMessageBox::warning(
            this,
            tr("Migration Plan Changed"),
            tr("Wallet UTXOs or fee rates changed while unlocking. The preview has been refreshed — please review and confirm again."));
        refreshStatusAndPreview();
        return;
    }

    struct OverrideCursorGuard {
        OverrideCursorGuard() { QApplication::setOverrideCursor(Qt::WaitCursor); }
        ~OverrideCursorGuard() { QApplication::restoreOverrideCursor(); }
    } cursor_guard;
    auto res = m_model->wallet().migrateToPQ(
        mode,
        /*dry_run=*/false,
        pinned_rate,
        int64_t{MAX_STANDARD_TX_WEIGHT});

    if (!res) {
        QMessageBox::critical(
            this,
            tr("Quantum Migration Failed"),
            QString::fromStdString(util::ErrorString(res).original));
        refreshStatusAndPreview();
        return;
    }

    m_showing_broadcast_result = true;
    m_broadcast_txids.clear();
    for (const auto& b : res->batches) {
        if (b.txid.has_value()) {
            m_broadcast_txids.append(QString::fromStdString(*b.txid));
        }
    }
    m_copy_txids_button->setVisible(!m_broadcast_txids.isEmpty());
    populateTable(*res);

    // Refresh top status counters without wiping the broadcast TXID table.
    m_status = m_model->wallet().getQuantumMigrationStatus();
    const auto fmt = [unit](CAmount amt, int64_t count) {
        return tr("%1 (%2 UTXO(s))")
            .arg(BitcoinUnits::formatWithUnit(unit, amt, false, BitcoinUnits::SeparatorStyle::ALWAYS))
            .arg(count);
    };
    m_pq_value_label->setText(fmt(m_status.pq_balance, m_status.pq_utxo_count));
    m_exposed_value_label->setText(fmt(m_status.legacy_exposed_balance, m_status.legacy_exposed_utxo_count));
    m_hashed_value_label->setText(fmt(m_status.legacy_hashed_balance, m_status.legacy_hashed_utxo_count));
    m_remaining_value_label->setText(
        fmt(m_status.remaining_legacy_balance,
            m_status.legacy_exposed_utxo_count + m_status.legacy_hashed_utxo_count));
    updateActionButtons();

    Q_EMIT migrationCompleted();

    if (res->created_new_pq_root) {
        QMessageBox::information(
            this,
            tr("Back Up Your Wallet Now"),
            tr("Migration broadcast succeeded and created new post-quantum <code>wpq()</code> keys "
               "that are NOT in any prior backup.<br><br>"
               "Use <b>File → Backup Wallet</b> right now to save an updated backup."));
    }
}

void QuantumMigrationDialog::copyBroadcastTxids()
{
    if (!m_broadcast_txids.isEmpty()) {
        GUIUtil::setClipboard(m_broadcast_txids.join(QLatin1Char('\n')));
    }
}
