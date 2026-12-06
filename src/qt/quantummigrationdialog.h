// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_QUANTUMMIGRATIONDIALOG_H
#define BITCOIN_QT_QUANTUMMIGRATIONDIALOG_H

#include <interfaces/wallet.h>

#include <QDialog>
#include <QStringList>

class WalletModel;

QT_BEGIN_NAMESPACE
class QCheckBox;
class QComboBox;
class QDoubleSpinBox;
class QLabel;
class QPushButton;
class QTableWidget;
QT_END_NAMESPACE

/** Modal dialog guiding wallet holders through sweeping legacy outputs to
 *  post-quantum P2WPQH (witness v2, mars1z...) addresses (WO-017 / MQ-24b). */
class QuantumMigrationDialog : public QDialog
{
    Q_OBJECT

public:
    explicit QuantumMigrationDialog(WalletModel* model, QWidget* parent = nullptr);

Q_SIGNALS:
    void migrationCompleted();

private Q_SLOTS:
    void refreshStatusAndPreview();
    void updatePreview();
    void executeMigration();
    void copyBroadcastTxids();

private:
    std::string selectedMode() const;
    std::optional<CFeeRate> selectedFeeRate() const;
    void populateTable(const interfaces::QuantumMigrationResult& res);
    void updateActionButtons();

    WalletModel* const m_model;
    interfaces::QuantumMigrationStatus m_status;
    interfaces::QuantumMigrationResult m_last_preview;
    bool m_has_valid_preview{false};
    bool m_showing_broadcast_result{false};
    bool m_initialized_mode{false};
    QStringList m_broadcast_txids;

    QLabel* m_banner_label{nullptr};
    QLabel* m_pq_value_label{nullptr};
    QLabel* m_exposed_value_label{nullptr};
    QLabel* m_hashed_value_label{nullptr};
    QLabel* m_remaining_value_label{nullptr};
    QLabel* m_caveat_label{nullptr};

    QComboBox* m_mode_combo{nullptr};
    QCheckBox* m_custom_fee_check{nullptr};
    QDoubleSpinBox* m_fee_rate_spin{nullptr};
    QPushButton* m_refresh_button{nullptr};

    QTableWidget* m_batches_table{nullptr};
    QLabel* m_summary_label{nullptr};
    QPushButton* m_copy_txids_button{nullptr};
    QPushButton* m_migrate_button{nullptr};
    QPushButton* m_close_button{nullptr};
};

#endif // BITCOIN_QT_QUANTUMMIGRATIONDIALOG_H
