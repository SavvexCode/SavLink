#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shobjidl.h>
#include <filesystem>
#include <string>
#include <vector>
#include <algorithm>
#include <memory>
#include <stdexcept>

#include <QApplication>
#include <QClipboard>
#include <QMainWindow>
#include <QWidget>
#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QListWidget>
#include <QListWidgetItem>
#include <QLineEdit>
#include <QSignalBlocker>
#include <QComboBox>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QTimer>
#include <QSet>
#include <QStatusBar>
#include <QMessageBox>
#include <QFile>
#include <QFileDialog>
#include <QInputDialog>
#include <QProcess>
#include <QDir>
#include <QStandardPaths>
#include <QCloseEvent>
#include <QSizePolicy>
#include <QIcon>
#include <QRegularExpression>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QSettings>
#include <QCheckBox>

#include "savlink/trusted_peers.hpp"
#include "savlink/device_identity.hpp"
#include "savlink/network_interfaces.hpp"

namespace {
struct ShareSession {
    std::filesystem::path root;
    HANDLE process{};
};

struct MountSession {
    std::string id;
    std::wstring drive;
    HANDLE process{};
    HANDLE event{};
    ULONGLONG unmount_requested_at{};
    bool unmount_warned{};
    bool external{};
};

std::wstring widen(const std::string& value) {
    if (value.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, 0, value.c_str(),
        static_cast<int>(value.size()), nullptr, 0);
    std::wstring result(static_cast<size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.c_str(),
        static_cast<int>(value.size()), result.data(), count);
    return result;
}

QString displayName(const savlink::trust::TrustedPeer& peer) {
    if (!peer.name.empty() && peer.name.rfind("peer-", 0) != 0)
        return QString::fromUtf8(peer.name.c_str());
    const QString shortId = QString::fromStdString(peer.device_id).left(8).toUpper();
    return QStringLiteral("SavLink device %1").arg(shortId);
}

class SavLinkWindow final : public QMainWindow {
public:
    SavLinkWindow() {
        appDir = std::filesystem::path(QCoreApplication::applicationDirPath().toStdWString());
        projectDir = std::filesystem::path(
            QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation).toStdWString());
        std::filesystem::create_directories(projectDir);
        const auto legacyData = appDir.parent_path() / L".savlink";
        const auto userData = projectDir / L".savlink";
        if (!std::filesystem::exists(userData) && std::filesystem::exists(legacyData)) {
            std::error_code migrationError;
            std::filesystem::copy(legacyData, userData,
                std::filesystem::copy_options::recursive, migrationError);
            if (migrationError)
                QMessageBox::warning(this, QStringLiteral("SavLink data migration"),
                    QStringLiteral("Existing device identity could not be migrated: %1")
                        .arg(QString::fromStdString(migrationError.message())));
        }
        // All desktop-launched node processes inherit this absolute identity path.
        // Signing and identity creation must never depend on a child process working directory.
        if (_wputenv_s(L"SAVLINK_HOME", userData.c_str()) != 0)
            throw std::runtime_error("Could not configure the SavLink identity directory");
        std::filesystem::create_directories(userData);
        const auto identity = savlink::identity::load_or_create_identity();
        if (identity.device_id.empty() || identity.signing_public_key_hex.empty())
            throw std::runtime_error("SavLink device identity initialization was incomplete");

        std::filesystem::current_path(projectDir);
        setWindowTitle(QStringLiteral("SavLink | Connected Storage"));
        const auto logoPath = appDir / L"assets" / L"savlink.svg";
        if (std::filesystem::exists(logoPath)) setWindowIcon(QIcon(QString::fromStdWString(logoPath.wstring())));
        setMinimumSize(1040, 700);
        resize(1240, 820);
        buildUi();
        refreshPeers();
        pollTimer = new QTimer(this);
        pollTimer->setInterval(250);
        connect(pollTimer, &QTimer::timeout, this, [this] { pollSessions(); pollSharing(); });
        pollTimer->start();
        QSettings settings;
        if (settings.value(QStringLiteral("network/autoListenForPairing"), false).toBool())
            QTimer::singleShot(700, this, [this] { startWindowsPairingListener(); });
        auto* presenceTimer = new QTimer(this);
        connect(presenceTimer, &QTimer::timeout, this, [this] { checkPresence(); });
        presenceTimer->start(12000);
        QTimer::singleShot(1500, this, [this] { checkPresence(); });
    }

protected:
    void closeEvent(QCloseEvent* event) override {
        // Sharing is owned by this dashboard: stop it before closing so folders are not
        // left exposed after the user closes the manager. Existing mount behavior is unchanged.
        stopSharing(false);
        if (pairingProcess) {
            pairingProcess->kill();
            pairingProcess->waitForFinished(1500);
        }
        if (pairingListenerProcess) {
            pairingListenerProcess->kill();
            pairingListenerProcess->waitForFinished(1500);
        }
        for (auto& session : sessions) {
            if (session.event) CloseHandle(session.event);
            if (session.process) CloseHandle(session.process);
        }
        const bool noActiveMounts = sessions.empty();
        sessions.clear();
        if (ethernetFallbackActive && noActiveMounts && !shareSession.process) {
            QProcess restore;
            restore.setProgram(QString::fromStdWString((appDir / L"savlink-node.exe").wstring()));
            restore.setArguments({QStringLiteral("--ethernet-fallback-restore-all")});
            restore.setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
            restore.start();
            if (restore.waitForStarted(3000) && restore.waitForFinished(120000) && restore.exitCode() == 0)
                ethernetFallbackActive = false;
        }
        event->accept();
    }

private:
    std::filesystem::path appDir, projectDir;
    std::vector<savlink::trust::TrustedPeer> peers;
    std::vector<MountSession> sessions;
    ShareSession shareSession;
    QString selectedShareFolder;
    QProcess* pairingProcess{};
    QProcess* pairingListenerProcess{};
    QString pairingOutput;
    QString pairingListenerOutput;
    bool pairingApprovalPrompted{};
    bool pairingListenerReady{};
    bool ethernetFallbackActive{};
    QTimer* pollTimer{};
    QProcess* presenceProcess{};
    QSet<QString> onlineIds;

    // Listens for a few seconds; a trusted device counts as online while it announces itself.
    void checkPresence() {
        if (presenceProcess) return;
        const auto node = appDir / L"savlink-node.exe";
        presenceProcess = new QProcess(this);
        presenceProcess->setProgram(QString::fromStdWString(node.wstring()));
        presenceProcess->setArguments({QStringLiteral("--discover"), QStringLiteral("5")});
        presenceProcess->setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
        presenceProcess->setProcessChannelMode(QProcess::MergedChannels);
        connect(presenceProcess, &QProcess::finished, this, [this](int code, QProcess::ExitStatus) {
            const QString output = QString::fromUtf8(presenceProcess->readAll());
            presenceProcess->deleteLater();
            presenceProcess = nullptr;
            if (code != 0) return;
            static const QRegularExpression found(QStringLiteral("\\(device ID: ([0-9a-f]{32})\\)"));
            onlineIds.clear();
            auto matches = found.globalMatch(output);
            while (matches.hasNext()) onlineIds.insert(matches.next().captured(1));
            for (int i = 0; i < deviceList->count() && i < static_cast<int>(peers.size()); ++i) {
                const auto& peer = peers[static_cast<size_t>(i)];
                deviceList->item(i)->setText(displayName(peer).toUpper() + QStringLiteral("\n") + presenceText(peer.device_id));
            }
        });
        presenceProcess->start();
    }

    QString presenceText(const std::string& id) {
        const int running = sessionCount(id);
        if (running > 0)
            return QStringLiteral("CONNECTED  |  %1 drive(s): %2")
                .arg(running).arg(mountedDriveSummary(id));
        return onlineIds.contains(QString::fromStdString(id)) ? QStringLiteral("ONLINE") : QStringLiteral("OFFLINE");
    }
    QListWidget* deviceList{};
    QLabel* selectedName{};
    QLabel* selectedId{};
    QLabel* selectedFingerprint{};
    QLabel* pairedCount{};
    QLabel* mountedCount{};
    QLabel* statusLabel{};
    QLineEdit* renameEdit{};
    QPushButton* renameButton{};
    QPushButton* forgetButton{};
    QLabel* renameLabel{};
    QLabel* driveLabel{};
    std::string renameEditDeviceId;
    bool renameDirty{};
    QComboBox* driveBox{};
    QPushButton* mountButton{};
    QStackedWidget* pages{};
    QPushButton* overviewNav{};
    QPushButton* devicesNav{};
    QPushButton* sharesNav{};
    QPushButton* settingsNav{};
    QLabel* shareFolderLabel{};
    QListWidget* sharedFolderList{};
    QLabel* shareStateLabel{};
    QLabel* pairingAddressLabel{};
    QPushButton* chooseFolderButton{};
    QPushButton* startShareButton{};
    QPushButton* stopShareButton{};
    QPushButton* listenPairingButton{};

    QString activeId() const {
        const int row = deviceList ? deviceList->currentRow() : -1;
        if (row < 0 || row >= static_cast<int>(peers.size())) return {};
        return QString::fromStdString(peers[static_cast<size_t>(row)].device_id);
    }

    int sessionIndex(const std::string& id) const {
        for (size_t i = 0; i < sessions.size(); ++i)
            if (sessions[i].id == id) return static_cast<int>(i);
        return -1;
    }

    int sessionCount(const std::string& id) const {
        return static_cast<int>(std::count_if(sessions.begin(), sessions.end(),
            [&id](const MountSession& session) { return session.id == id; }));
    }

    QString mountedDriveSummary(const std::string& id) const {
        QStringList drives;
        for (const auto& session : sessions)
            if (session.id == id && !session.drive.empty())
                drives << QString::fromStdWString(session.drive);
        return drives.join(QStringLiteral(", "));
    }

    bool driveInUse(wchar_t letter) const {
        const DWORD mask = GetLogicalDrives();
        return mask == 0 || (mask & (1UL << (towupper(letter) - L'A'))) != 0;
    }

    QString suggestedDrive(const std::string& id) const {
        const int existing = sessionIndex(id);
        if (existing >= 0) return QString::fromStdWString(sessions[static_cast<size_t>(existing)].drive);
        for (wchar_t letter = L'S'; letter <= L'Z'; ++letter) {
            if (driveInUse(letter)) continue;
            bool reserved = false;
            for (const auto& session : sessions)
                if (!session.drive.empty() && session.drive.front() == letter) reserved = true;
            if (!reserved) return QString(QChar(letter)) + QLatin1Char(':');
        }
        return {};
    }

    QLabel* heading(const QString& text, int size = 25) {
        auto* label = new QLabel(text);
        label->setObjectName(QStringLiteral("heading"));
        label->setStyleSheet(QString("font-size:%1px;font-weight:700;color:#F2F5FA;").arg(size));
        return label;
    }

    QFrame* card() {
        auto* frame = new QFrame;
        frame->setObjectName(QStringLiteral("card"));
        frame->setFrameShape(QFrame::NoFrame);
        return frame;
    }

    QPushButton* navButton(const QString& text) {
        auto* button = new QPushButton(text);
        button->setObjectName(QStringLiteral("navButton"));
        button->setCheckable(true);
        button->setCursor(Qt::PointingHandCursor);
        button->setMinimumHeight(44);
        return button;
    }

    QPushButton* actionButton(const QString& text, bool primary = false) {
        auto* button = new QPushButton(text);
        button->setObjectName(primary ? QStringLiteral("primaryButton") : QStringLiteral("secondaryButton"));
        button->setCursor(Qt::PointingHandCursor);
        button->setMinimumHeight(42);
        return button;
    }

    QWidget* makePlaceholder(const QString& title, const QString& description, const QString& detail) {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(34, 34, 34, 34);
        layout->setSpacing(16);
        layout->addWidget(heading(title, 28));
        auto* sub = new QLabel(description);
        sub->setObjectName(QStringLiteral("muted"));
        layout->addWidget(sub);
        layout->addStretch();
        auto* panel = card();
        auto* panelLayout = new QVBoxLayout(panel);
        panelLayout->setContentsMargins(28, 28, 28, 28);
        auto* icon = heading(QStringLiteral("◈"), 38);
        icon->setStyleSheet(QStringLiteral("color:#6EA8FE;font-size:38px;font-weight:700;"));
        panelLayout->addWidget(icon);
        panelLayout->addWidget(heading(title, 20));
        auto* note = new QLabel(detail);
        note->setObjectName(QStringLiteral("muted"));
        note->setWordWrap(true);
        panelLayout->addWidget(note);
        layout->addWidget(panel, 0, Qt::AlignCenter);
        layout->addStretch();
        return page;
    }

    QStringList localIpv4Addresses() const {
        QStringList lines;
        try {
            for (const auto& item : savlink::network::enumerate_network_interfaces()) {
                if (!item.is_up || item.is_loopback || item.ipv4_address.empty()) continue;
                QString adapterType = QStringLiteral("Network");
                if (item.kind == savlink::network::InterfaceKind::ethernet)
                    adapterType = item.is_physical ? QStringLiteral("Ethernet · physical")
                                                   : QStringLiteral("Ethernet · virtual");
                else if (item.kind == savlink::network::InterfaceKind::wifi)
                    adapterType = QStringLiteral("Wi-Fi");
                lines << QStringLiteral("%1 (%2)    %3")
                    .arg(QString::fromStdString(item.name), adapterType,
                         QString::fromStdString(item.ipv4_address));
            }
        } catch (const std::exception& error) {
            lines << QStringLiteral("Could not read network adapters: %1")
                .arg(QString::fromUtf8(error.what()));
        }
        if (lines.isEmpty())
            lines << QStringLiteral("No active IPv4 address found. Connect Ethernet or Wi-Fi, then refresh.");
        return lines;
    }

    void refreshPairingAddresses() {
        if (pairingAddressLabel)
            pairingAddressLabel->setText(localIpv4Addresses().join(QStringLiteral("\n")));
    }

    void runEthernetFallback(bool restore) {
        const QString command = QStringLiteral(
            "$ErrorActionPreference='Stop'; "
            "Get-NetAdapter -IncludeHidden:$false | "
            "Where-Object { $_.HardwareInterface -eq $true -and $_.NdisPhysicalMedium -eq 14 } | "
            "ForEach-Object { $a=$_; $ips=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '127.*' } | ForEach-Object { $_.IPAddress }); "
            "[pscustomobject]@{Name=$a.Name;ifIndex=$a.ifIndex;Status=$a.Status;InterfaceDescription=$a.InterfaceDescription;IPv4=($ips -join ',')} } | "
            "ConvertTo-Json -Compress");
        QProcess inventory;
        inventory.start(QStringLiteral("powershell.exe"),
            {QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
             QStringLiteral("-Command"), command});
        if (!inventory.waitForStarted(3000) || !inventory.waitForFinished(10000)) {
            QMessageBox::warning(this, QStringLiteral("Ethernet adapter inspection"),
                QStringLiteral("Windows could not inspect physical Ethernet adapters."));
            return;
        }
        if (inventory.exitCode() != 0) {
            QMessageBox::warning(this, QStringLiteral("Ethernet adapter inspection"),
                QString::fromUtf8(inventory.readAllStandardError()));
            return;
        }

        QJsonParseError parseError{};
        const auto document = QJsonDocument::fromJson(inventory.readAllStandardOutput(), &parseError);
        if (parseError.error != QJsonParseError::NoError || document.isNull()) {
            QMessageBox::warning(this, QStringLiteral("Ethernet adapter inspection"),
                QStringLiteral("Windows returned an invalid adapter inventory."));
            return;
        }
        QJsonArray adapters;
        if (document.isArray()) adapters = document.array();
        else if (document.isObject()) adapters.append(document.object());

        QStringList choices;
        QVector<quint32> indices;
        for (const auto& value : adapters) {
            const auto item = value.toObject();
            if (!restore && item.value(QStringLiteral("Status")).toString() != QStringLiteral("Up"))
                continue;
            const auto index = item.value(QStringLiteral("ifIndex")).toInt();
            if (index <= 0) continue;
            const auto name = item.value(QStringLiteral("Name")).toString();
            const auto description = item.value(QStringLiteral("InterfaceDescription")).toString();
            choices << QStringLiteral("%1 — %2 (adapter %3)")
                .arg(name, description).arg(index);
            indices.append(static_cast<quint32>(index));
        }
        if (choices.isEmpty()) {
            QMessageBox::information(this, QStringLiteral("No eligible Ethernet adapter"),
                restore
                    ? QStringLiteral("No physical Ethernet adapter was found.")
                    : QStringLiteral("No physical Ethernet adapter is currently link-up. Connect the cable between the PCs, wait for the adapter to show Connected, then retry. SavLink adds a temporary address without replacing the adapter's existing IPv4, DHCP, gateway or DNS settings."));
            return;
        }

        bool accepted = false;
        const QString selected = QInputDialog::getItem(this,
            restore ? QStringLiteral("Restore Ethernet configuration")
                    : QStringLiteral("Choose direct Ethernet adapter"),
            restore ? QStringLiteral("Select the adapter whose SavLink temporary address should be removed:")
                    : QStringLiteral("Select the physical Ethernet adapter for the temporary direct-link address:"),
            choices, 0, false, &accepted);
        if (!accepted || selected.isEmpty()) return;
        const int selectedIndex = choices.indexOf(selected);
        if (selectedIndex < 0 || selectedIndex >= indices.size()) return;
        const auto interfaceIndex = indices[selectedIndex];

        QStringList arguments;
        if (restore) {
            arguments << QStringLiteral("--ethernet-fallback-restore")
                      << QString::number(interfaceIndex);
        } else {
            const auto answer = QMessageBox::warning(this,
                QStringLiteral("Set up direct Ethernet"),
                QStringLiteral("SavLink will choose a random unused address from 192.168.100.1–192.168.100.254 "
                    "and add it to the selected physical Ethernet adapter. Do this on both PCs. "
                    "Each PC chooses independently; existing DHCP, gateway, DNS and other addresses are preserved. "
                    "Windows will ask for administrator approval. You can restore SavLink's temporary address later."),
                QMessageBox::Apply | QMessageBox::Cancel, QMessageBox::Cancel);
            if (answer != QMessageBox::Apply) return;
            arguments << QStringLiteral("--ethernet-fallback-apply")
                      << QString::number(interfaceIndex);
        }

        QProcess helper;
        helper.setProgram(QString::fromStdWString((appDir / L"savlink-node.exe").wstring()));
        helper.setArguments(arguments);
        helper.setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
        helper.start();
        if (!helper.waitForStarted(3000) || !helper.waitForFinished(120000)) {
            helper.kill();
            helper.waitForFinished(2000);
            QMessageBox::warning(this, QStringLiteral("Ethernet fallback"),
                QStringLiteral("The elevated network helper did not finish. Check the Windows permission prompt and try again."));
            return;
        }
        const QString output = QString::fromUtf8(helper.readAllStandardOutput()).trimmed();
        const QString error = QString::fromUtf8(helper.readAllStandardError()).trimmed();
        if (helper.exitCode() != 0) {
            QMessageBox::warning(this, QStringLiteral("Ethernet fallback was not applied"),
                error.isEmpty() ? output : error);
            return;
        }
        refreshPairingAddresses();
        ethernetFallbackActive = !restore;
        QMessageBox::information(this,
            restore ? QStringLiteral("Ethernet fallback restored")
                    : QStringLiteral("Ethernet fallback configured"),
            output.isEmpty()
                ? (restore ? QStringLiteral("The SavLink temporary address was restored.")
                           : QStringLiteral("The temporary direct-link address was added."))
                : output);
    }

    QWidget* buildDevicesPage() {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(34, 28, 34, 24);
        layout->setSpacing(18);
        layout->addWidget(heading(QStringLiteral("Devices"), 30));
        auto* subtitle = new QLabel(QStringLiteral(
            "Pair another Windows PC or connect an Android phone, then manage trusted devices."));
        subtitle->setObjectName(QStringLiteral("muted"));
        subtitle->setWordWrap(true);
        layout->addWidget(subtitle);

        auto* panel = card();
        auto* panelLayout = new QVBoxLayout(panel);
        panelLayout->setContentsMargins(24, 22, 24, 22);
        panelLayout->setSpacing(12);
        panelLayout->addWidget(heading(QStringLiteral("This PC's pairing addresses"), 20));
        auto* hint = new QLabel(QStringLiteral(
            "PC pairing uses automatic discovery. To pair an Android phone, enter the phone IPv4 address shown under Secure pairing on Android. The addresses below identify this PC's active network links."));
        hint->setObjectName(QStringLiteral("muted"));
        hint->setWordWrap(true);
        panelLayout->addWidget(hint);
        pairingAddressLabel = new QLabel;
        pairingAddressLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        pairingAddressLabel->setWordWrap(true);
        pairingAddressLabel->setStyleSheet(QStringLiteral(
            "font-family:Consolas;font-size:14px;color:#DDEAFF;background:#101A28;"
            "border:1px solid #2B3D56;border-radius:8px;padding:14px;"));
        panelLayout->addWidget(pairingAddressLabel);
        auto* actions = new QHBoxLayout;
        auto* refresh = actionButton(QStringLiteral("Refresh addresses"));
        auto* copy = actionButton(QStringLiteral("Copy first address"));
        auto* listen = actionButton(QStringLiteral("Listen for PC pairing"), true);
        auto* fallback = actionButton(QStringLiteral("Direct Ethernet fallback"));
        auto* restoreFallback = actionButton(QStringLiteral("Restore fallback"));
        actions->addWidget(refresh);
        actions->addWidget(copy);
        actions->addWidget(listen);
        actions->addWidget(fallback);
        actions->addWidget(restoreFallback);
        actions->addStretch();
        panelLayout->addLayout(actions);
        connect(refresh, &QPushButton::clicked, this, [this] { refreshPairingAddresses(); });
        connect(fallback, &QPushButton::clicked, this, [this] { runEthernetFallback(false); });
        connect(restoreFallback, &QPushButton::clicked, this, [this] { runEthernetFallback(true); });
        connect(copy, &QPushButton::clicked, this, [this] {
            const auto lines = localIpv4Addresses();
            const QString first = lines.isEmpty() ? QString() : lines.first().section(QStringLiteral("    "), -1);
            if (!first.isEmpty() && first.contains(QLatin1Char('.'))) {
                QApplication::clipboard()->setText(first);
                setStatus(QStringLiteral("Copied pairing address %1").arg(first));
            } else setStatus(QStringLiteral("No IPv4 address is available to copy."));
        });
        connect(listen, &QPushButton::clicked, this, [this] {
            refreshPairingAddresses();
            const QString addresses = localIpv4Addresses().join(QStringLiteral("\n"));
            QMessageBox::information(this, QStringLiteral("Pairing address for this PC"),
                QStringLiteral("Leave this listener running. The other PC can discover this computer automatically. "
                    "Both computers must approve the identity check.\n\nActive network addresses:\n%1").arg(addresses));
            const auto setup = QMessageBox::question(this,
                QStringLiteral("Direct Ethernet setup"),
                QStringLiteral("Are these PCs connected directly by Ethernet without a router? "
                    "Choose Yes to let SavLink assign this PC a random unused 192.168.100.1–254 address. "
                    "Do the same on the other PC. Choose No if both PCs are already on a working local network."),
                QMessageBox::Yes | QMessageBox::No | QMessageBox::Cancel, QMessageBox::No);
            if (setup == QMessageBox::Cancel) return;
            if (setup == QMessageBox::Yes) {
                runEthernetFallback(false);
                if (!ethernetFallbackActive) return;
            }
            startWindowsPairingListener();
        });
        layout->addWidget(panel);
        auto* steps = card();
        auto* stepsLayout = new QVBoxLayout(steps);
        stepsLayout->setContentsMargins(24, 20, 24, 20);
        stepsLayout->addWidget(heading(QStringLiteral("How PC pairing works"), 19));
        auto* explanation = new QLabel(QStringLiteral(
            "1. Connect both PCs to the same Ethernet link or local network.\n"
            "2. On the receiving PC, select Listen for pairing and leave SavLink open.\n"
            "3. On the other PC, select Pair another PC and choose the discovered computer.\n"
            "4. Review and approve the identity fingerprint on both screens.\n"
            "5. Pairing saves trust on both computers, so either PC can initiate sharing after approval."));
        explanation->setObjectName(QStringLiteral("muted"));
        explanation->setWordWrap(true);
        stepsLayout->addWidget(explanation);
        layout->addWidget(steps);
        layout->addStretch();
        refreshPairingAddresses();
        return page;
    }

    QWidget* buildSettingsPage() {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(34, 28, 34, 24);
        layout->setSpacing(18);
        layout->addWidget(heading(QStringLiteral("Settings"), 30));
        auto* subtitle = new QLabel(QStringLiteral("Application, network and security information."));
        subtitle->setObjectName(QStringLiteral("muted"));
        layout->addWidget(subtitle);
        auto* panel = card();
        auto* content = new QVBoxLayout(panel);
        content->setContentsMargins(24, 22, 24, 22);
        content->setSpacing(18);
        auto addSection = [content](const QString& title, const QString& body) {
            auto* sectionTitle = new QLabel(title);
            sectionTitle->setObjectName(QStringLiteral("eyebrow"));
            auto* detail = new QLabel(body);
            detail->setObjectName(QStringLiteral("muted"));
            detail->setWordWrap(true);
            content->addWidget(sectionTitle);
            content->addWidget(detail);
        };
        auto* autoListen = new QCheckBox(QStringLiteral("Automatically listen for incoming PC pairing requests when SavLink starts"));
        QSettings settings;
        autoListen->setChecked(settings.value(QStringLiteral("network/autoListenForPairing"), false).toBool());
        connect(autoListen, &QCheckBox::toggled, this, [](bool enabled) {
            QSettings preferences;
            preferences.setValue(QStringLiteral("network/autoListenForPairing"), enabled);
        });
        content->addWidget(autoListen);
        auto* gamingMode = new QCheckBox(QStringLiteral("Use Gaming mode for new mounts (512 MiB cache, 4 MiB blocks)"));
        gamingMode->setChecked(settings.value(QStringLiteral("mount/gamingMode"), false).toBool());
        connect(gamingMode, &QCheckBox::toggled, this, [](bool enabled) {
            QSettings preferences;
            preferences.setValue(QStringLiteral("mount/gamingMode"), enabled);
        });
        content->addWidget(gamingMode);
        addSection(QStringLiteral("DEVICE IDENTITY"),
            QStringLiteral("Your device identity and trusted-device list are stored in your Windows user profile. They are preserved across application updates."));
        addSection(QStringLiteral("NETWORK SECURITY"),
            QStringLiteral("SavLink uses local-network discovery, explicit device approval and encrypted sessions. Only devices you trust can access folders you choose to share."));
        addSection(QStringLiteral("FILE EXPLORER INTEGRATION"),
            QStringLiteral("WinFsp provides the Windows filesystem driver used for mounted SavLink drives. SavLink Setup checks for it and installs it when needed."));
        addSection(QStringLiteral("SHARING PERMISSIONS"),
            QStringLiteral("Shared folders are read only in this release. Saved folder selections persist in this Windows profile; active sharing stops when SavLink closes."));
        addSection(QStringLiteral("THIRD-PARTY SOFTWARE"),
            QStringLiteral("WinFsp - Windows File System Proxy. Copyright (C) Bill Zissimopoulos. https://github.com/winfsp/winfsp"));
        layout->addWidget(panel);
        layout->addStretch();
        return page;
    }

    void buildUi() {
        setStyleSheet(R"(
            QMainWindow,QWidget { background:#0B1019;color:#E9EEF7;font-family:"Segoe UI";font-size:14px; }
            QLabel { background:transparent; }
            QFrame#sidebar { background:#0E1521;border-right:1px solid #202B3B; }
            QFrame#card { background:#141E2C;border:1px solid #223047;border-radius:14px; }
            QLabel#muted { color:#93A4BC;font-size:13px; }
            QLabel#eyebrow { color:#7F93AE;font-size:11px;font-weight:700;letter-spacing:1px; }
            QPushButton#navButton { text-align:left;padding:0 15px;border:0;border-radius:9px;color:#9AAAC0;background:transparent;font-weight:600; }
            QPushButton#navButton:hover { background:#172438;color:#EAF1FC; }
            QPushButton#navButton:checked { background:#1A3150;color:#8DBBFF;border:1px solid #315B91; }
            QPushButton#primaryButton { background:#397FE8;border:1px solid #4C8FF5;border-radius:9px;color:white;font-weight:700;padding:0 16px; }
            QPushButton#primaryButton:hover { background:#4A8CF0; }
            QPushButton#secondaryButton { background:#1B293B;border:1px solid #2B3D56;border-radius:9px;color:#DCE6F5;font-weight:600;padding:0 16px; }
            QPushButton#secondaryButton:hover { background:#24364D; }
            QPushButton#activeButton { background:#246B49;border:1px solid #3A9A69;border-radius:9px;color:#E9FFF2;font-weight:700;padding:0 16px; }
            QPushButton#activeButton:hover { background:#2C8057; }
            QCheckBox { background:transparent; spacing:9px; color:#DCE6F5; }
            QCheckBox::indicator { width:16px;height:16px; }
            QLineEdit,QComboBox { background:#0E1724;border:1px solid #2B3B52;border-radius:8px;padding:9px 11px;color:#EAF1FC;selection-background-color:#397FE8; }
            QLineEdit:focus,QComboBox:focus { border:1px solid #5596F5; }
            QListWidget { background:transparent;border:0;outline:0; }
            QListWidget::item { background:#101A28;border:1px solid #25344A;border-radius:10px;padding:13px;margin:4px 0;color:#EAF1FC; }
            QListWidget::item:selected { background:#1A3150;border:1px solid #397FE8; }
            QStatusBar { background:#0E1521;color:#93A4BC;border-top:1px solid #202B3B; }
        )");

        auto* root = new QWidget;
        auto* rootLayout = new QHBoxLayout(root);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(0);

        auto* sidebar = new QFrame;
        sidebar->setObjectName(QStringLiteral("sidebar"));
        sidebar->setFixedWidth(224);
        auto* side = new QVBoxLayout(sidebar);
        side->setContentsMargins(18, 24, 18, 20);
        side->setSpacing(10);

        auto* brandRow = new QHBoxLayout;
        auto* brandMark = new QLabel;
        brandMark->setAlignment(Qt::AlignCenter);
        brandMark->setFixedSize(42, 42);
        const auto logoPath = appDir / L"assets" / L"savlink.svg";
        if (std::filesystem::exists(logoPath))
            brandMark->setPixmap(QIcon(QString::fromStdWString(logoPath.wstring())).pixmap(42, 42));
        auto* brandText = new QVBoxLayout;
        auto* brand = new QLabel(QStringLiteral("SavLink"));
        brand->setStyleSheet(QStringLiteral("font-size:20px;font-weight:800;color:#F5F8FD;"));
        auto* tagline = new QLabel(QStringLiteral("CONNECTED STORAGE"));
        tagline->setStyleSheet(QStringLiteral("font-size:9px;font-weight:700;color:#8094AF;letter-spacing:1px;"));
        brandText->addWidget(brand); brandText->addWidget(tagline);
        brandRow->addWidget(brandMark); brandRow->addLayout(brandText); brandRow->addStretch();
        side->addLayout(brandRow);
        side->addSpacing(32);
        auto* section = new QLabel(QStringLiteral("WORKSPACE"));
        section->setObjectName(QStringLiteral("eyebrow"));
        side->addWidget(section);
        overviewNav = navButton(QStringLiteral("⌂   Overview"));
        devicesNav = navButton(QStringLiteral("▦   Devices"));
        sharesNav = navButton(QStringLiteral("▤   Shared folders"));
        settingsNav = navButton(QStringLiteral("⚙   Settings"));
        side->addWidget(overviewNav); side->addWidget(devicesNav);
        side->addWidget(sharesNav); side->addWidget(settingsNav);
        side->addStretch();
        auto* foot = new QLabel(QStringLiteral("SAVLINK  |  WINDOWS"));
        foot->setObjectName(QStringLiteral("eyebrow"));
        side->addWidget(foot);

        pages = new QStackedWidget;
        pages->addWidget(buildOverviewPage());
        pages->addWidget(buildDevicesPage());
        pages->addWidget(buildSharesPage());
        pages->addWidget(buildSettingsPage());

        rootLayout->addWidget(sidebar);
        rootLayout->addWidget(pages, 1);
        setCentralWidget(root);
        statusBar()->showMessage(QStringLiteral("Ready  |  Trusted devices are saved on this PC"));

        auto selectPage = [this](int page) {
            pages->setCurrentIndex(page);
            overviewNav->setChecked(page == 0);
            devicesNav->setChecked(page == 1);
            sharesNav->setChecked(page == 2);
            settingsNav->setChecked(page == 3);
        };
        connect(overviewNav, &QPushButton::clicked, this, [selectPage] { selectPage(0); });
        connect(devicesNav, &QPushButton::clicked, this, [selectPage] { selectPage(1); });
        connect(sharesNav, &QPushButton::clicked, this, [selectPage] { selectPage(2); });
        connect(settingsNav, &QPushButton::clicked, this, [selectPage] { selectPage(3); });
        selectPage(0);
    }

    QWidget* buildSharesPage() {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(34, 28, 34, 24);
        layout->setSpacing(18);
        layout->addWidget(heading(QStringLiteral("Shared folders"), 30));
        auto* subtitle = new QLabel(QStringLiteral(
            "Make one selected folder available to your trusted SavLink devices over your local network."));
        subtitle->setObjectName(QStringLiteral("muted"));
        subtitle->setWordWrap(true);
        layout->addWidget(subtitle);

        auto* panel = card();
        auto* panelLayout = new QVBoxLayout(panel);
        panelLayout->setContentsMargins(22, 22, 22, 22);
        panelLayout->setSpacing(14);
        panelLayout->addWidget(heading(QStringLiteral("Folder access"), 19));
        auto* safety = new QLabel(QStringLiteral(
            "READ ONLY SHARE     Trusted devices only     No uploads, edits or deletions"));
        safety->setObjectName(QStringLiteral("muted"));
        safety->setWordWrap(true);
        panelLayout->addWidget(safety);

        sharedFolderList = new QListWidget;
        sharedFolderList->setMinimumHeight(120);
        QSettings shareSettings;
        const QStringList savedFolders = shareSettings.value(QStringLiteral("sharing/folders")).toStringList();
        for (const auto& folder : savedFolders)
            if (QDir(folder).exists()) sharedFolderList->addItem(folder);
        if (sharedFolderList->count() > 0) {
            sharedFolderList->setCurrentRow(0);
            selectedShareFolder = sharedFolderList->currentItem()->text();
        }
        panelLayout->addWidget(sharedFolderList);
        shareFolderLabel = new QLabel(selectedShareFolder.isEmpty()
            ? QStringLiteral("No folder selected") : selectedShareFolder);
        shareFolderLabel->setObjectName(QStringLiteral("muted"));
        shareFolderLabel->setWordWrap(true);
        shareFolderLabel->setMinimumHeight(42);
        panelLayout->addWidget(shareFolderLabel);

        auto* actions = new QHBoxLayout;
        chooseFolderButton = actionButton(QStringLiteral("Add folder"));
        auto* removeFolderButton = actionButton(QStringLiteral("Remove selected"));
        startShareButton = actionButton(QStringLiteral("Start sharing"), true);
        stopShareButton = actionButton(QStringLiteral("Stop sharing"));
        actions->addWidget(chooseFolderButton);
        actions->addWidget(removeFolderButton);
        actions->addWidget(startShareButton);
        stopShareButton->hide();
        actions->addStretch();
        panelLayout->addLayout(actions);

        shareStateLabel = new QLabel(QStringLiteral("Not sharing"));
        shareStateLabel->setObjectName(QStringLiteral("muted"));
        panelLayout->addWidget(shareStateLabel);
        layout->addWidget(panel);
        layout->addStretch();

        auto* note = new QLabel(QStringLiteral(
            "Bidirectional access: you can keep this PC sharing its selected folder while mounting a paired PC from the Devices page. "
            "Both directions run independently; neither side has to stop sharing to browse the other PC. "
            "Security: SavLink verifies trusted device identities. Active sharing stops when this window closes."));
        note->setObjectName(QStringLiteral("muted"));
        note->setWordWrap(true);
        layout->addWidget(note);

        connect(chooseFolderButton, &QPushButton::clicked, this, [this] {
            const QString folder = QFileDialog::getExistingDirectory(
                this, QStringLiteral("Choose a folder to share"), selectedShareFolder);
            if (folder.isEmpty()) return;
            if (shareSession.process) {
                setStatus(QStringLiteral("Stop the current share before changing its folder."));
                return;
            }
            const QString cleanFolder = QDir::cleanPath(folder);
            for (int i = 0; i < sharedFolderList->count(); ++i)
                if (sharedFolderList->item(i)->text().compare(cleanFolder, Qt::CaseInsensitive) == 0) {
                    sharedFolderList->setCurrentRow(i);
                    return;
                }
            sharedFolderList->addItem(cleanFolder);
            sharedFolderList->setCurrentRow(sharedFolderList->count() - 1);
            QStringList folders;
            for (int i = 0; i < sharedFolderList->count(); ++i) folders << sharedFolderList->item(i)->text();
            QSettings settings;
            settings.setValue(QStringLiteral("sharing/folders"), folders);
        });
        connect(sharedFolderList, &QListWidget::currentTextChanged, this, [this](const QString& folder) {
            selectedShareFolder = folder;
            shareFolderLabel->setText(folder.isEmpty() ? QStringLiteral("No folder selected") : folder);
            shareStateLabel->setText(folder.isEmpty() ? QStringLiteral("Not sharing") : QStringLiteral("Saved  |  Ready to share read only"));
            startShareButton->setEnabled(!folder.isEmpty() && !shareSession.process);
        });
        connect(removeFolderButton, &QPushButton::clicked, this, [this] {
            auto* item = sharedFolderList->currentItem();
            if (!item) return;
            if (shareSession.process && selectedShareFolder == item->text()) {
                setStatus(QStringLiteral("Stop sharing this folder before removing it from the manager."));
                return;
            }
            delete sharedFolderList->takeItem(sharedFolderList->row(item));
            QStringList folders;
            for (int i = 0; i < sharedFolderList->count(); ++i) folders << sharedFolderList->item(i)->text();
            QSettings settings;
            settings.setValue(QStringLiteral("sharing/folders"), folders);
            selectedShareFolder = sharedFolderList->currentItem() ? sharedFolderList->currentItem()->text() : QString();
            shareFolderLabel->setText(selectedShareFolder.isEmpty() ? QStringLiteral("No folder selected") : selectedShareFolder);
            startShareButton->setEnabled(!selectedShareFolder.isEmpty() && !shareSession.process);
        });
        connect(startShareButton, &QPushButton::clicked, this, [this] {
            if (shareSession.process) stopSharing(true); else startSharing();
        });
        startShareButton->setEnabled(!selectedShareFolder.isEmpty());
        stopShareButton->setEnabled(false);
        return page;
    }

    void startSharing() {
        if (shareSession.process) {
            setStatus(QStringLiteral("A folder is already being shared."));
            return;
        }
        if (selectedShareFolder.isEmpty()) {
            setStatus(QStringLiteral("Choose a folder before starting a share."));
            return;
        }
        const std::filesystem::path root(selectedShareFolder.toStdWString());
        std::error_code ec;
        if (!std::filesystem::is_directory(root, ec) || ec) {
            setStatus(QStringLiteral("The selected folder is no longer available."));
            return;
        }
        const auto node = appDir / L"savlink-node.exe";
        if (!std::filesystem::exists(node)) {
            setStatus(QStringLiteral("savlink-node.exe must be beside SavLink."));
            return;
        }

        const auto logPath = appDir / L"savlink-share.log";
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE log = CreateFileW(logPath.c_str(), GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, &security, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (log == INVALID_HANDLE_VALUE) {
            setStatus(QStringLiteral("Could not create the sharing diagnostic log."));
            return;
        }

        // The LAN server's default port is 45825. Keep its existing authenticated
        // implementation; the desktop app only supervises its process.
        std::wstring command = L"\"" + node.wstring() +
            L"\" --share-listen-lan \"" + root.wstring() + L"\"";
        std::vector<wchar_t> writable(command.begin(), command.end());
        writable.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = log;
        startup.hStdError = log;
        startup.hStdInput = log;
        PROCESS_INFORMATION process{};
        const BOOL created = CreateProcessW(node.c_str(), writable.data(), nullptr, nullptr,
            TRUE, CREATE_NO_WINDOW, nullptr, projectDir.c_str(), &startup, &process);
        CloseHandle(log);
        if (!created) {
            setStatus(QStringLiteral("Could not start the sharing server."));
            return;
        }
        CloseHandle(process.hThread);
        shareSession.root = root;
        shareSession.process = process.hProcess;
        shareFolderLabel->setText(QString::fromStdWString(root.wstring()));
        shareStateLabel->setText(QStringLiteral("Starting read only share  |  TCP port 45825"));
        chooseFolderButton->setEnabled(false);
        // Keep the button neutral while the listener is still initializing.
        // It turns green only after pollSharing observes the server-ready marker.
        updateToggleButton(startShareButton, QStringLiteral("Starting sharing..."), false);
        startShareButton->setEnabled(true);
        stopShareButton->setEnabled(false);
        setStatus(QStringLiteral("Starting the sharing service. Waiting for it to become ready..."));
    }

    void stopSharing(bool updateStatus) {
        if (!shareSession.process) return;
        // The server is a dedicated child process with no shared mount handles.
        // Terminating this isolated worker closes its listening socket immediately.
        if (WaitForSingleObject(shareSession.process, 0) == WAIT_TIMEOUT)
            TerminateProcess(shareSession.process, ERROR_CANCELLED);
        WaitForSingleObject(shareSession.process, 2000);
        CloseHandle(shareSession.process);
        shareSession.process = nullptr;
        shareSession.root.clear();
        if (shareFolderLabel) shareFolderLabel->setText(selectedShareFolder.isEmpty()
            ? QStringLiteral("No folder selected") : selectedShareFolder);
        if (shareStateLabel) shareStateLabel->setText(QStringLiteral("Not sharing"));
        if (chooseFolderButton) chooseFolderButton->setEnabled(true);
        if (startShareButton) { updateToggleButton(startShareButton, QStringLiteral("Start sharing"), false); startShareButton->setEnabled(!selectedShareFolder.isEmpty()); }
        if (stopShareButton) stopShareButton->setEnabled(false);
        if (updateStatus) setStatus(QStringLiteral("Folder sharing stopped."));
    }

    void pollSharing() {
        if (!shareSession.process) return;
        if (WaitForSingleObject(shareSession.process, 0) == WAIT_TIMEOUT) {
            if (shareStateLabel && shareStateLabel->text().startsWith(QStringLiteral("Starting"))) {
                QFile diagnostic(QString::fromStdWString((appDir / L"savlink-share.log").wstring()));
                if (diagnostic.open(QIODevice::ReadOnly | QIODevice::Text)) {
                    const QString output = QString::fromUtf8(diagnostic.readAll());
                    if (output.contains(QStringLiteral("Accepting up to 16 concurrent authenticated client sessions."))) {
                        shareStateLabel->setText(QStringLiteral("Sharing active  |  TCP port 45825"));
                        updateToggleButton(startShareButton, QStringLiteral("Sharing active - Stop"), true);
                        setStatus(QStringLiteral("Your selected folder is now shared with trusted devices."));
                    }
                }
            }
            return;
        }
        if (WaitForSingleObject(shareSession.process, 0) == WAIT_OBJECT_0) {
            DWORD exitCode = 1;
            GetExitCodeProcess(shareSession.process, &exitCode);
            CloseHandle(shareSession.process);
            shareSession.process = nullptr;
            shareSession.root.clear();
            QFile diagnostic(QString::fromStdWString((appDir / L"savlink-share.log").wstring()));
            QString detail;
            if (diagnostic.open(QIODevice::ReadOnly | QIODevice::Text)) {
                detail = QString::fromUtf8(diagnostic.readAll()).trimmed();
                if (detail.size() > 500) detail = detail.right(500);
            }
            const bool cleanExit = exitCode == ERROR_SUCCESS;
            shareStateLabel->setText(cleanExit ? QStringLiteral("Sharing stopped")
                : QStringLiteral("Sharing could not stay active\n%1").arg(detail.isEmpty()
                    ? QStringLiteral("See the SavLink diagnostic log.") : detail));
            chooseFolderButton->setEnabled(true);
            updateToggleButton(startShareButton, QStringLiteral("Start sharing"), false);
            startShareButton->setEnabled(!selectedShareFolder.isEmpty());
            stopShareButton->setEnabled(false);
            setStatus(cleanExit ? QStringLiteral("Sharing server stopped.")
                : QStringLiteral("Sharing failed. %1").arg(detail));
        }
    }

    QWidget* buildOverviewPage() {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(34, 28, 34, 24);
        layout->setSpacing(18);

        auto* top = new QHBoxLayout;
        auto* titleBox = new QVBoxLayout;
        titleBox->addWidget(heading(QStringLiteral("Your devices"), 30));
        auto* subtitle = new QLabel(QStringLiteral("Secure access to storage shared by your trusted devices."));
        subtitle->setObjectName(QStringLiteral("muted"));
        titleBox->addWidget(subtitle);
        top->addLayout(titleBox); top->addStretch();
        auto* pairPc = actionButton(QStringLiteral("Pair with a PC"));
        connect(pairPc, &QPushButton::clicked, this, [this] { startPcPairing(); });
        top->addWidget(pairPc, 0, Qt::AlignVCenter);
        auto* pairPhone = actionButton(QStringLiteral("Pair with Android"));
        connect(pairPhone, &QPushButton::clicked, this, [this] { startAndroidPairing(); });
        top->addWidget(pairPhone, 0, Qt::AlignVCenter);
        listenPairingButton = actionButton(QStringLiteral("Listen for PC pairing"));
        connect(listenPairingButton, &QPushButton::clicked, this, [this] {
            if (pairingListenerProcess) {
                pairingListenerProcess->kill();
                setStatus(QStringLiteral("Stopped listening for PC pairing."));
                return;
            }
            refreshPairingAddresses();
            startWindowsPairingListener();
        });
        top->addWidget(listenPairingButton, 0, Qt::AlignVCenter);
        auto* refresh = actionButton(QStringLiteral("↻  Refresh"));
        connect(refresh, &QPushButton::clicked, this, [this] { refreshPeers(); });
        top->addWidget(refresh, 0, Qt::AlignVCenter);
        layout->addLayout(top);

        auto* stats = new QHBoxLayout;
        stats->setSpacing(14);
        stats->addWidget(statCard(QStringLiteral("PAIRED DEVICES"), QStringLiteral("0"), &pairedCount));
        stats->addWidget(statCard(QStringLiteral("MOUNTED DRIVES"), QStringLiteral("0"), &mountedCount));
        stats->addWidget(statCard(QStringLiteral("CONNECTION"), QStringLiteral("Secure"), nullptr));
        layout->addLayout(stats);

        auto* content = new QHBoxLayout;
        content->setSpacing(16);
        auto* listCard = card();
        auto* listLayout = new QVBoxLayout(listCard);
        listLayout->setContentsMargins(18, 18, 18, 18);
        auto* listHead = new QHBoxLayout;
        auto* listTitle = heading(QStringLiteral("Trusted devices"), 17);
        listHead->addWidget(listTitle); listHead->addStretch();
        auto* count = new QLabel(QStringLiteral("SAVED LOCALLY"));
        count->setObjectName(QStringLiteral("eyebrow"));
        listHead->addWidget(count);
        listLayout->addLayout(listHead);
        deviceList = new QListWidget;
        deviceList->setSpacing(5);
        listLayout->addWidget(deviceList, 1);
        auto* emptyHint = new QLabel(QStringLiteral("Only devices approved through secure pairing appear here."));
        emptyHint->setObjectName(QStringLiteral("muted"));
        emptyHint->setWordWrap(true);
        listLayout->addWidget(emptyHint);
        content->addWidget(listCard, 3);

        auto* detailCard = card();
        auto* detail = new QVBoxLayout(detailCard);
        detail->setContentsMargins(20, 20, 20, 20);
        detail->setSpacing(11);
        auto* detailEyebrow = new QLabel(QStringLiteral("SELECTED DEVICE"));
        detailEyebrow->setObjectName(QStringLiteral("eyebrow"));
        detail->addWidget(detailEyebrow);
        selectedName = heading(QStringLiteral("No device selected"), 20);
        detail->addWidget(selectedName);
        selectedId = new QLabel(QStringLiteral("Pair a device to get started."));
        selectedId->setObjectName(QStringLiteral("muted"));
        selectedId->setWordWrap(true);
        detail->addWidget(selectedId);
        selectedFingerprint = new QLabel;
        selectedFingerprint->setObjectName(QStringLiteral("muted"));
        selectedFingerprint->setWordWrap(true);
        detail->addWidget(selectedFingerprint);
        detail->addSpacing(8);
        renameLabel = new QLabel(QStringLiteral("DEVICE NAME"));
        renameLabel->setObjectName(QStringLiteral("eyebrow"));
        detail->addWidget(renameLabel);
        renameEdit = new QLineEdit;
        renameEdit->setPlaceholderText(QStringLiteral("e.g. Bedroom-PC"));
        connect(renameEdit, &QLineEdit::textEdited, this, [this] { renameDirty = true; });
        detail->addWidget(renameEdit);
        renameButton = actionButton(QStringLiteral("Save device name"));
        detail->addWidget(renameButton);
        connect(renameButton, &QPushButton::clicked, this, [this] { renameSelected(); });
        forgetButton = actionButton(QStringLiteral("Forget paired device"));
        detail->addWidget(forgetButton);
        connect(forgetButton, &QPushButton::clicked, this, [this] {
            const int row = deviceList->currentRow();
            if (row < 0 || row >= static_cast<int>(peers.size())) return;
            const auto peer = peers[static_cast<size_t>(row)];
            if (sessionIndex(peer.device_id) >= 0) {
                setStatus(QStringLiteral("Unmount this device before forgetting it."));
                return;
            }
            if (QMessageBox::question(this, QStringLiteral("Forget paired device"),
                QStringLiteral("Forget %1 and remove its trusted keys?").arg(displayName(peer)),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
            try {
                savlink::trust::untrust_peer(peer.device_id);
                refreshPeers();
                setStatus(QStringLiteral("Paired device forgotten."));
            } catch (const std::exception& error) {
                setStatus(QStringLiteral("Could not forget device: %1").arg(QString::fromUtf8(error.what())));
            }
        });
        detail->addSpacing(8);
        driveLabel = new QLabel(QStringLiteral("EXPLORER DRIVE"));
        driveLabel->setObjectName(QStringLiteral("eyebrow"));
        detail->addWidget(driveLabel);
        driveBox = new QComboBox;
        for (char letter = 'S'; letter <= 'Z'; ++letter)
            driveBox->addItem(QString(QChar(letter)) + QLatin1Char(':'));
        detail->addWidget(driveBox);
        mountButton = actionButton(QStringLiteral("Mount in File Explorer"), true);
        detail->addWidget(mountButton);
        connect(mountButton, &QPushButton::clicked, this, [this] { mountSelected(); });
        detail->addStretch();
        content->addWidget(detailCard, 2);
        layout->addLayout(content, 1);

        connect(deviceList, &QListWidget::currentRowChanged, this, [this] { selectionChanged(); });
        return page;
    }

    QWidget* statCard(const QString& title, const QString& initial, QLabel** valueOut) {
        auto* panel = card();
        auto* layout = new QVBoxLayout(panel);
        layout->setContentsMargins(18, 14, 18, 14);
        auto* label = new QLabel(title);
        label->setObjectName(QStringLiteral("eyebrow"));
        auto* value = heading(initial, 25);
        layout->addWidget(label); layout->addWidget(value);
        if (valueOut) *valueOut = value;
        return panel;
    }

    void updateToggleButton(QPushButton* button, const QString& text, bool active) {
        if (!button) return;
        button->setText(text);
        button->setObjectName(active ? QStringLiteral("activeButton") : QStringLiteral("secondaryButton"));
        button->style()->unpolish(button);
        button->style()->polish(button);
    }

    void setStatus(const QString& message) {
        statusBar()->showMessage(message);
    }

    void startWindowsPairingListener() {
        if (pairingListenerProcess) {
            setStatus(QStringLiteral("The pairing listener is already running."));
            return;
        }
        const auto node = appDir / L"savlink-node.exe";
        if (!std::filesystem::exists(node)) {
            QMessageBox::critical(this, QStringLiteral("SavLink node missing"),
                QStringLiteral("savlink-node.exe must be beside SavLink Desktop."));
            return;
        }
        pairingListenerOutput.clear();
        pairingListenerReady = false;
        pairingListenerProcess = new QProcess(this);
        pairingListenerProcess->setProgram(QString::fromStdWString(node.wstring()));
        pairingListenerProcess->setArguments({QStringLiteral("--pair-listen-lan"), QStringLiteral("45823")});
        pairingListenerProcess->setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
        pairingListenerProcess->setProcessChannelMode(QProcess::MergedChannels);
        connect(pairingListenerProcess, &QProcess::readyReadStandardOutput, this, [this] {
            const QString output = QString::fromUtf8(pairingListenerProcess->readAllStandardOutput());
            static const QString prompt = QStringLiteral("Approve and trust this device? Type YES:");
            pairingListenerOutput += output;
            if (!pairingListenerReady &&
                pairingListenerOutput.contains(QStringLiteral("SavLink pairing listener waiting on"))) {
                pairingListenerReady = true;
                updateToggleButton(listenPairingButton, QStringLiteral("Listening for PC pairing"), true);
                setStatus(QStringLiteral("Pairing listener is ready on port 45823."));
            }
            if (pairingListenerOutput.contains(prompt)) {
                const int promptAt = pairingListenerOutput.indexOf(prompt);
                const QString details = pairingListenerOutput.left(promptAt).trimmed();
                pairingListenerOutput.clear();
                const auto choice = QMessageBox::question(this, QStringLiteral("Approve incoming PC"),
                    details + QStringLiteral("\n\nOnly approve if this is the PC you intend to pair."),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                pairingListenerProcess->write(choice == QMessageBox::Yes ? "YES\n" : "NO\n");
            }
        });
        connect(pairingListenerProcess, &QProcess::finished, this,
            [this](int exitCode, QProcess::ExitStatus exitStatus) {
                const bool success = exitStatus == QProcess::NormalExit && exitCode == 0;
                if (pairingListenerProcess) {
                    pairingListenerProcess->deleteLater();
                    pairingListenerProcess = nullptr;
                }
                pairingListenerReady = false;
                if (listenPairingButton) updateToggleButton(listenPairingButton, QStringLiteral("Listen for PC pairing"), false);
                refreshPeers();
                setStatus(success ? QStringLiteral("Incoming PC pairing completed.")
                                  : QStringLiteral("Pairing listener stopped. Start it again if needed."));
            });
        pairingListenerProcess->start();
        if (!pairingListenerProcess->waitForStarted(3000)) {
            const QString error = pairingListenerProcess->errorString();
            pairingListenerProcess->deleteLater();
            pairingListenerProcess = nullptr;
            pairingListenerReady = false;
            QMessageBox::critical(this, QStringLiteral("Could not start pairing listener"), error);
            return;
        }
        updateToggleButton(listenPairingButton, QStringLiteral("Starting pairing listener..."), false);
        setStatus(QStringLiteral("Starting the pairing listener and preparing LAN discovery..."));
    }

    void startPcPairing() {
        if (pairingProcess) {
            setStatus(QStringLiteral("A pairing attempt is already running."));
            return;
        }
        const auto node = appDir / L"savlink-node.exe";
        if (!std::filesystem::exists(node)) {
            QMessageBox::critical(this, QStringLiteral("SavLink node missing"),
                QStringLiteral("savlink-node.exe must be beside SavLink Desktop."));
            return;
        }

        // The peer must be listening before it can advertise the pairing endpoint.
        // Discover the endpoint instead of asking users to copy/type an IP address.
        QProcess discovery;
        discovery.setProgram(QString::fromStdWString(node.wstring()));
        discovery.setArguments({QStringLiteral("--discover"), QStringLiteral("8")});
        discovery.setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
        discovery.setProcessChannelMode(QProcess::MergedChannels);
        discovery.start();
        if (!discovery.waitForStarted(3000)) {
            QMessageBox::warning(this, QStringLiteral("Discovery unavailable"),
                QStringLiteral("SavLink could not start its network discovery service."));
            return;
        }
        if (!discovery.waitForFinished(11000)) {
            discovery.kill();
            discovery.waitForFinished(1000);
        }
        const QString discoveryOutput = QString::fromUtf8(discovery.readAll());
        static const QRegularExpression peerPattern(
            QStringLiteral("Peer discovered: (.+?) \\(device ID: ([0-9a-f]{32})\\) at ([0-9.]+):([0-9]+)"));
        QStringList choices;
        QStringList deviceIds;
        auto matches = peerPattern.globalMatch(discoveryOutput);
        while (matches.hasNext()) {
            const auto match = matches.next();
            const QString label = QStringLiteral("%1  ·  %2:%3")
                .arg(match.captured(1), match.captured(3), match.captured(4));
            if (!choices.contains(label)) {
                choices << label;
                deviceIds << match.captured(2);
            }
        }
        if (choices.isEmpty()) {
            QMessageBox prompt(this);
            prompt.setWindowTitle(QStringLiteral("No pairing listener found"));
            prompt.setText(QStringLiteral("No SavLink pairing listener was discovered."));
            prompt.setInformativeText(QStringLiteral(
                "On the other PC, open SavLink and choose Listen for PC pairing. If the direct Ethernet cable has no usable IP configuration, configure the temporary address on the physical Ethernet adapter on both PCs, then retry. Each PC selects its own unused address; the fallback can be restored from this page."));
            auto* configure = prompt.addButton(QStringLiteral("Configure direct Ethernet"), QMessageBox::AcceptRole);
            prompt.addButton(QMessageBox::Close);
            prompt.exec();
            if (prompt.clickedButton() == configure)
                runEthernetFallback(false);
            return;
        }
        bool accepted = false;
        const QString selected = QInputDialog::getItem(this, QStringLiteral("Select a PC"),
            QStringLiteral("Choose the discovered PC you want to pair with:"), choices, 0, false, &accepted);
        if (!accepted || selected.isEmpty()) return;
        const int selectedIndex = choices.indexOf(selected);
        const QString deviceId = deviceIds.value(selectedIndex);
        if (deviceId.isEmpty()) return;

        pairingOutput.clear();
        pairingApprovalPrompted = false;
        pairingProcess = new QProcess(this);
        pairingProcess->setProgram(QString::fromStdWString(node.wstring()));
        pairingProcess->setArguments({QStringLiteral("--pair-connect-auto"), deviceId});
        pairingProcess->setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
        pairingProcess->setProcessChannelMode(QProcess::MergedChannels);
        connect(pairingProcess, &QProcess::readyReadStandardOutput, this, [this] {
            pairingOutput += QString::fromUtf8(pairingProcess->readAllStandardOutput());
            const QString prompt = QStringLiteral("Approve and trust this device? Type YES:");
            if (!pairingApprovalPrompted && pairingOutput.contains(prompt)) {
                pairingApprovalPrompted = true;
                const int promptAt = pairingOutput.indexOf(prompt);
                const QString details = pairingOutput.left(promptAt).trimmed();
                const auto choice = QMessageBox::question(this, QStringLiteral("Approve another PC"),
                    details + QStringLiteral("\n\nOnly approve if this is the PC you intend to pair."),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                pairingProcess->write(choice == QMessageBox::Yes ? "YES\n" : "NO\n");
                setStatus(choice == QMessageBox::Yes
                    ? QStringLiteral("Waiting for approval on the other PC…")
                    : QStringLiteral("Pairing rejected on this PC."));
            }
        });
        connect(pairingProcess, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
            if (!pairingProcess) return;
            setStatus(QStringLiteral("Could not run the pairing process: %1").arg(pairingProcess->errorString()));
        });
        connect(pairingProcess, &QProcess::finished, this,
            [this](int exitCode, QProcess::ExitStatus exitStatus) {
                const bool success = exitStatus == QProcess::NormalExit && exitCode == 0;
                const QString output = pairingOutput.trimmed();
                if (pairingProcess) {
                    pairingProcess->deleteLater();
                    pairingProcess = nullptr;
                }
                pairingApprovalPrompted = false;
                if (success) {
                    refreshPeers();
                    setStatus(QStringLiteral("PC paired successfully. You can now share a folder."));
                    QMessageBox::information(this, QStringLiteral("Pairing complete"),
                        QStringLiteral("The other PC is now trusted.\n\nNext, choose a folder under Shared folders and start sharing."));
                } else {
                    setStatus(QStringLiteral("Pairing did not complete. Check that both devices approved the same request."));
                    QMessageBox::warning(this, QStringLiteral("Pairing failed"),
                        output.isEmpty() ? QStringLiteral("The pairing connection ended before it completed.") : output);
                }
            });
        pairingProcess->start();
        if (!pairingProcess->waitForStarted(3000)) {
            const QString error = pairingProcess->errorString();
            pairingProcess->deleteLater();
            pairingProcess = nullptr;
            QMessageBox::critical(this, QStringLiteral("Pairing could not start"), error);
            return;
        }
        setStatus(QStringLiteral("Discovering and connecting to the selected PC pairing listener…"));
    }

    void startAndroidPairing() {
        if (pairingProcess) {
            setStatus(QStringLiteral("A pairing attempt is already running."));
            return;
        }
        const auto node = appDir / L"savlink-node.exe";
        if (!std::filesystem::exists(node)) {
            QMessageBox::critical(this, QStringLiteral("SavLink node missing"),
                QStringLiteral("savlink-node.exe must be beside SavLink Desktop."));
            return;
        }
        bool accepted = false;
        const QString address = QInputDialog::getText(this, QStringLiteral("Pair with Android"),
            QStringLiteral("Enter the phone IPv4 address shown under Secure pairing (port 45823):"),
            QLineEdit::Normal, QString(), &accepted).trimmed();
        static const QRegularExpression ipv4(QStringLiteral("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$"));
        if (!accepted || address.isEmpty()) return;
        const auto octets = address.split(QLatin1Char('.'));
        bool validIpv4 = ipv4.match(address).hasMatch() && octets.size() == 4;
        for (const auto& octet : octets) {
            bool ok = false;
            const int value = octet.toInt(&ok);
            validIpv4 = validIpv4 && ok && value >= 0 && value <= 255;
        }
        if (!validIpv4) {
            QMessageBox::warning(this, QStringLiteral("Invalid address"),
                QStringLiteral("Enter a valid IPv4 address such as 192.168.1.100."));
            return;
        }
        const QString port = QStringLiteral("45823");
        pairingOutput.clear();
        pairingApprovalPrompted = false;
        pairingProcess = new QProcess(this);
        pairingProcess->setProgram(QString::fromStdWString(node.wstring()));
        pairingProcess->setArguments({QStringLiteral("--pair-connect-lan"), address, port});
        pairingProcess->setWorkingDirectory(QString::fromStdWString(projectDir.wstring()));
        pairingProcess->setProcessChannelMode(QProcess::MergedChannels);
        connect(pairingProcess, &QProcess::readyReadStandardOutput, this, [this] {
            pairingOutput += QString::fromUtf8(pairingProcess->readAllStandardOutput());
            const QString prompt = QStringLiteral("Approve and trust this device? Type YES:");
            if (!pairingApprovalPrompted && pairingOutput.contains(prompt)) {
                pairingApprovalPrompted = true;
                const int promptAt = pairingOutput.indexOf(prompt);
                const QString details = pairingOutput.left(promptAt).trimmed();
                const auto choice = QMessageBox::question(this, QStringLiteral("Approve Android phone"),
                    details + QStringLiteral("\n\nOnly approve if this is your phone and the fingerprint is expected."),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                pairingProcess->write(choice == QMessageBox::Yes ? "YES\n" : "NO\n");
                setStatus(choice == QMessageBox::Yes ? QStringLiteral("Waiting for approval on the phone…")
                                                     : QStringLiteral("Pairing rejected on this PC."));
            }
        });
        connect(pairingProcess, &QProcess::finished, this,
            [this](int exitCode, QProcess::ExitStatus exitStatus) {
                const bool success = exitStatus == QProcess::NormalExit && exitCode == 0;
                const QString output = pairingOutput.trimmed();
                if (pairingProcess) { pairingProcess->deleteLater(); pairingProcess = nullptr; }
                pairingApprovalPrompted = false;
                if (success) {
                    refreshPeers();
                    setStatus(QStringLiteral("Android phone paired successfully."));
                    QMessageBox::information(this, QStringLiteral("Pairing complete"),
                        QStringLiteral("The Android phone is now trusted. Choose a shared folder to access its storage."));
                } else {
                    setStatus(QStringLiteral("Android pairing did not complete."));
                    QMessageBox::warning(this, QStringLiteral("Android pairing failed"),
                        output.isEmpty() ? QStringLiteral("The pairing connection ended before it completed.") : output);
                }
            });
        pairingProcess->start();
        if (!pairingProcess->waitForStarted(3000)) {
            const QString error = pairingProcess->errorString();
            pairingProcess->deleteLater(); pairingProcess = nullptr;
            QMessageBox::critical(this, QStringLiteral("Pairing could not start"), error);
            return;
        }
        setStatus(QStringLiteral("Connecting to Android pairing listener at %1:45823…").arg(address));
    }

    void recoverExistingMounts() {
        const DWORD mountedMask = GetLogicalDrives();
        if (mountedMask == 0) return;
        for (const auto& peer : peers) {
            // Recover every drive belonging to this peer. A peer can have more than
            // one live mount (for example, mounts created before a dashboard restart).
            for (wchar_t letter = L'S'; letter <= L'Z'; ++letter) {
                const DWORD bit = 1UL << (towupper(letter) - L'A');
                if ((mountedMask & bit) == 0) continue;
                const std::wstring drive = std::wstring(1, letter) + L":";
                const bool alreadyTracked = std::any_of(sessions.begin(), sessions.end(),
                    [&peer, &drive](const MountSession& session) {
                        return session.id == peer.device_id && session.drive == drive;
                    });
                if (alreadyTracked) continue;
                const std::wstring eventName = L"Local\\SavLinkUnmount_" +
                    widen(peer.device_id) + L"_" + letter;
                HANDLE event = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, eventName.c_str());
                if (!event) continue;
                MountSession recovered;
                recovered.id = peer.device_id;
                recovered.drive = drive;
                recovered.event = event;
                recovered.external = true;
                sessions.push_back(std::move(recovered));
            }
        }
    }

    void refreshPeers() {
        const QString previous = activeId();
        peers = savlink::trust::list_trusted_peers();
        recoverExistingMounts();
        deviceList->clear();
        int restore = -1;
        for (size_t i = 0; i < peers.size(); ++i) {
            const auto& peer = peers[i];
            auto* item = new QListWidgetItem;
            const QString name = displayName(peer);
            const QString state = presenceText(peer.device_id);
            item->setText(name.toUpper() + QStringLiteral("\n") + state);
            item->setSizeHint(QSize(180, 62));
            deviceList->addItem(item);
            if (QString::fromStdString(peer.device_id) == previous) restore = static_cast<int>(i);
        }
        if (!peers.empty()) deviceList->setCurrentRow(restore >= 0 ? restore : 0);
        else {
            selectedName->setText(QStringLiteral("No device selected"));
            selectedId->setText(QStringLiteral("No trusted devices yet. Pair a device to get started."));
            selectedFingerprint->clear();
            renameEdit->clear();
            renameEdit->setPlaceholderText(QStringLiteral("Pair a device to rename it"));
            renameEdit->setEnabled(false);
            renameButton->setEnabled(false);
            forgetButton->setEnabled(false);
            renameLabel->setEnabled(false);
            driveBox->setEnabled(false);
            driveLabel->setEnabled(false);
            renameEditDeviceId.clear();
            renameDirty = false;
            mountButton->setText(QStringLiteral("Mount in File Explorer"));
            mountButton->setEnabled(false);
        }
        pairedCount->setText(QString::number(peers.size()));
        mountedCount->setText(QString::number(sessions.size()));
        if (!peers.empty()) selectionChanged();
        setStatus(QStringLiteral("%1 trusted device(s) saved on this PC").arg(peers.size()));
    }

    void selectionChanged() {
        const int row = deviceList->currentRow();
        if (row < 0 || row >= static_cast<int>(peers.size())) return;
        const auto& peer = peers[static_cast<size_t>(row)];
        selectedName->setText(displayName(peer));
        renameEdit->setEnabled(true);
        renameEdit->setPlaceholderText(QStringLiteral("e.g. Bedroom-PC"));
        renameButton->setEnabled(true);
        forgetButton->setEnabled(sessionIndex(peer.device_id) < 0);
        renameLabel->setEnabled(true);
        driveBox->setEnabled(true);
        driveLabel->setEnabled(true);
        selectedId->setText(QStringLiteral("Device ID\n%1").arg(QString::fromStdString(peer.device_id)));
        selectedFingerprint->setText(QStringLiteral("SHA256 fingerprint\n%1").arg(QString::fromStdString(peer.fingerprint)));
        if (renameEditDeviceId != peer.device_id || !renameDirty) {
            renameEditDeviceId = peer.device_id;
            renameDirty = false;
            const QSignalBlocker blocker(renameEdit);
            renameEdit->setText(peer.name.rfind("peer-", 0) == 0
                ? QString() : QString::fromStdString(peer.name));
        }
        const QString drive = suggestedDrive(peer.device_id);
        const int driveIndex = driveBox->findText(drive);
        if (driveIndex >= 0) driveBox->setCurrentIndex(driveIndex);
        const int mounted = sessionCount(peer.device_id);
        mountButton->setEnabled(!peer.public_key_hex.empty());
        mountButton->setText(mounted > 1
            ? QStringLiteral("Unmount all %1 drives").arg(mounted)
            : mounted == 1 ? QStringLiteral("Unmount drive")
                           : QStringLiteral("Mount in File Explorer"));
    }

    void renameSelected() {
        const int row = deviceList->currentRow();
        if (row < 0 || row >= static_cast<int>(peers.size())) {
            setStatus(QStringLiteral("Select a device before renaming it."));
            return;
        }
        const QString name = renameEdit->text().trimmed();
        if (name.isEmpty() || name.size() > 64) {
            setStatus(QStringLiteral("Device names must contain 1 to 64 characters."));
            return;
        }
        for (const QChar ch : name) {
            if (!(ch.isLetterOrNumber() || ch.isSpace() || ch == QLatin1Char('-') || ch == QLatin1Char('_'))) {
                setStatus(QStringLiteral("Use letters, numbers, spaces, hyphens or underscores."));
                return;
            }
        }
        auto& peer = peers[static_cast<size_t>(row)];
        try {
            savlink::trust::trust_peer(peer.device_id, peer.fingerprint,
                peer.public_key_hex, name.toStdString());
            renameDirty = false;
            refreshPeers();
            const QSignalBlocker blocker(renameEdit);
            renameEdit->setText(name);
            setStatus(QStringLiteral("Device name saved."));
        } catch (const std::exception& error) {
            setStatus(QStringLiteral("Could not save the device name: %1")
                .arg(QString::fromUtf8(error.what())));
        }
    }

    void mountSelected() {
        const int row = deviceList->currentRow();
        if (row < 0 || row >= static_cast<int>(peers.size())) {
            setStatus(QStringLiteral("Select a paired device first."));
            return;
        }
        const auto peer = peers[static_cast<size_t>(row)];
        const int existing = sessionCount(peer.device_id);
        if (existing > 0) {
            int signalled = 0;
            for (auto& session : sessions) {
                if (session.id != peer.device_id) continue;
                if (session.event && SetEvent(session.event)) {
                    session.unmount_requested_at = GetTickCount64();
                    session.unmount_warned = false;
                    ++signalled;
                }
            }
            if (signalled == existing)
                setStatus(QStringLiteral("Unmount requested for %1 drive(s). Waiting for open files and operations to finish…").arg(signalled));
            else
                setStatus(QStringLiteral("Unmount signal sent to %1 of %2 drive(s). Refresh after Windows releases them.").arg(signalled).arg(existing));
            return;
        }
        if (peer.public_key_hex.empty()) {
            setStatus(QStringLiteral("Secure pairing is incomplete. Pair this device again before mounting."));
            return;
        }
        const QString driveText = driveBox->currentText().trimmed().toUpper();
        if (driveText.size() != 2 || driveText[1] != QLatin1Char(':') ||
            driveText[0] < QLatin1Char('A') || driveText[0] > QLatin1Char('Z')) {
            setStatus(QStringLiteral("Choose a valid drive letter."));
            return;
        }
        wchar_t letter = driveText[0].toLatin1();
        bool occupied = driveInUse(letter);
        for (const auto& session : sessions)
            if (!session.drive.empty() && session.drive.front() == letter) occupied = true;
        QString finalDrive = driveText;
        if (occupied) {
            finalDrive = suggestedDrive(peer.device_id);
            if (finalDrive.isEmpty() || finalDrive.front() == driveText.front()) {
                setStatus(QStringLiteral("No free SavLink drive letter is available between S: and Z:."));
                return;
            }
            letter = finalDrive[0].toLatin1();
            driveBox->setCurrentText(finalDrive);
        }

        const auto node = appDir / L"savlink-node.exe";
        if (!std::filesystem::exists(node)) {
            setStatus(QStringLiteral("savlink-node.exe must be beside SavLink."));
            return;
        }
        const std::wstring eventName = L"Local\\SavLinkUnmount_" +
            widen(peer.device_id) + L"_" + letter;
        SetLastError(ERROR_SUCCESS);
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
        if (!event || GetLastError() == ERROR_ALREADY_EXISTS) {
            if (event) CloseHandle(event);
            setStatus(QStringLiteral("A previous mount control is still active. Refresh after it exits."));
            return;
        }
        const auto logPath = appDir / (std::wstring(L"savlink-") + letter + L".log");
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE log = CreateFileW(logPath.c_str(), GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, &security, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (log == INVALID_HANDLE_VALUE) {
            CloseHandle(event);
            setStatus(QStringLiteral("Could not create the mount diagnostic log."));
            return;
        }
        std::wstring command = L"\"" + node.wstring() + L"\" --auto-mount " +
            widen(peer.device_id) + L" auto " + finalDrive.toStdWString() +
            L" \"" + eventName + L"\"";
        QSettings mountSettings;
        const bool gamingMode = mountSettings.value(QStringLiteral("mount/gamingMode"), false).toBool();
        qputenv("SAVLINK_GAMING_MODE", gamingMode ? QByteArrayLiteral("1") : QByteArrayLiteral("0"));
        std::vector<wchar_t> writable(command.begin(), command.end());
        writable.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = log; startup.hStdError = log; startup.hStdInput = log;
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(node.c_str(), writable.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, projectDir.c_str(), &startup, &process)) {
            CloseHandle(log); CloseHandle(event);
            setStatus(QStringLiteral("Could not launch the SavLink mount worker."));
            return;
        }
        CloseHandle(log);
        CloseHandle(process.hThread);
        sessions.push_back({peer.device_id, finalDrive.toStdWString(), process.hProcess, event});
        refreshPeers();
        setStatus(QStringLiteral("Connecting securely. The drive will appear when the session is ready."));
    }

    void pollSessions() {
        bool changed = false;
        const ULONGLONG now = GetTickCount64();
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (it->external) {
                const DWORD mountedMask = GetLogicalDrives();
                const DWORD bit = 1UL << (towupper(it->drive.front()) - L'A');
                if (mountedMask == 0 || (mountedMask & bit) == 0) {
                    if (it->event) CloseHandle(it->event);
                    it = sessions.erase(it);
                    changed = true;
                    setStatus(QStringLiteral("Drive disconnected. Windows has released the mount."));
                    continue;
                }
                constexpr ULONGLONG graceMs = 12000;
                if (it->unmount_requested_at && !it->unmount_warned &&
                    now - it->unmount_requested_at >= graceMs) {
                    it->unmount_warned = true;
                    if (it->event) SetEvent(it->event);
                    setStatus(QStringLiteral("Unmount is taking longer than expected. Still waiting for Windows to release the drive."));
                }
                ++it;
                continue;
            }
            if (WaitForSingleObject(it->process, 0) == WAIT_OBJECT_0) {
                DWORD exitCode = 0;
                GetExitCodeProcess(it->process, &exitCode);
                CloseHandle(it->process);
                if (it->event) CloseHandle(it->event);
                const auto stoppedDrive = it->drive;
                const auto stoppedLog = appDir / (L"savlink-" + stoppedDrive.substr(0, 1) + L".log");
                it = sessions.erase(it);
                changed = true;
                if (exitCode == ERROR_SUCCESS) {
                    setStatus(QStringLiteral("Drive disconnected. Windows has released the mount."));
                } else {
                    QString detail;
                    QFile diagnostic(QString::fromStdWString(stoppedLog.wstring()));
                    if (diagnostic.open(QIODevice::ReadOnly | QIODevice::Text)) {
                        detail = QString::fromUtf8(diagnostic.readAll()).trimmed();
                        if (detail.size() > 1200) detail = detail.right(1200);
                    }
                    const QString message = detail.isEmpty()
                        ? QStringLiteral("The mount worker stopped without a diagnostic message. Log: %1")
                            .arg(QString::fromStdWString(stoppedLog.wstring()))
                        : QStringLiteral("The mount worker stopped (exit code %1).\n\n%2\n\nLog: %3")
                            .arg(exitCode).arg(detail).arg(QString::fromStdWString(stoppedLog.wstring()));
                    setStatus(QStringLiteral("Mount failed. See the diagnostic message and drive log."));
                    QMessageBox::critical(this, QStringLiteral("SavLink mount failed"), message);
                }
                continue;
            }
            constexpr ULONGLONG graceMs = 30000;
            if (it->unmount_requested_at && !it->unmount_warned &&
                now - it->unmount_requested_at >= graceMs) {
                it->unmount_warned = true;
                // Never kill a mounted filesystem worker automatically: Windows may
                // still be releasing open handles. Keep monitoring and report honestly.
                setStatus(QStringLiteral("Unmount is still waiting for Windows to release open handles. The worker remains alive; try closing Explorer windows using this drive."));
            }
            ++it;
        }
        if (changed) refreshPeers();
        else {
            mountedCount->setText(QString::number(sessions.size()));
            if (deviceList->currentRow() >= 0) selectionChanged();
        }
    }
};

} // namespace

int main(int argc, char* argv[]) {
    // Keep one dashboard process active. The same named mutex is also checked by
    // the installer so upgrades cannot race a running SavLink instance.
    HANDLE instanceMutex = CreateMutexW(nullptr, TRUE, L"SavLink.Desktop.Instance");
    if (!instanceMutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        MessageBoxW(nullptr, L"SavLink is already running.", L"SavLink", MB_OK | MB_ICONINFORMATION);
        if (instanceMutex) CloseHandle(instanceMutex);
        return 0;
    }
    SetCurrentProcessExplicitAppUserModelID(L"SavLink.Desktop");
    QApplication app(argc, argv);
#ifdef SAVLINK_ETHERNET_TEST_BUILD
    // Keep experimental builds isolated from the user's installed SavLink settings and identity.
    app.setApplicationName(QStringLiteral("SavLink-Ethernet-Test"));
#else
    app.setApplicationName(QStringLiteral("SavLink"));
#endif
    app.setOrganizationName(QStringLiteral("SavLink"));
    int result = 1;
    try {
        SavLinkWindow window;
        window.show();
        result = app.exec();
    } catch (const std::exception& error) {
        QMessageBox::critical(nullptr, QStringLiteral("SavLink startup failed"),
            QString::fromUtf8(error.what()));
    }
    ReleaseMutex(instanceMutex);
    CloseHandle(instanceMutex);
    return result;
}
