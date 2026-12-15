#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
#include <string>
#include <vector>
#include <algorithm>
#include <memory>

#include <QApplication>
#include <QMainWindow>
#include <QWidget>
#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QListWidget>
#include <QListWidgetItem>
#include <QLineEdit>
#include <QComboBox>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QTimer>
#include <QStatusBar>
#include <QMessageBox>
#include <QCloseEvent>
#include <QSizePolicy>

#include "savlink/trusted_peers.hpp"

namespace {
struct MountSession {
    std::string id;
    std::wstring drive;
    HANDLE process{};
    HANDLE event{};
    ULONGLONG unmount_requested_at{};
    bool unmount_warned{};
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
    if (peer.name.rfind("peer-", 0) == 0 || peer.name.empty())
        return QStringLiteral("Unnamed device");
    return QString::fromUtf8(peer.name.c_str());
}

class SavLinkWindow final : public QMainWindow {
public:
    SavLinkWindow() {
        setWindowTitle(QStringLiteral("SavLink — Connected Storage"));
        setMinimumSize(980, 660);
        resize(1180, 780);
        appDir = std::filesystem::path(QCoreApplication::applicationDirPath().toStdWString());
        projectDir = appDir.parent_path();
        std::filesystem::current_path(projectDir);
        buildUi();
        refreshPeers();
        pollTimer = new QTimer(this);
        pollTimer->setInterval(250);
        connect(pollTimer, &QTimer::timeout, this, [this] { pollSessions(); });
        pollTimer->start();
    }

protected:
    void closeEvent(QCloseEvent* event) override {
        // Closing the dashboard releases only our handles. Mount workers remain alive,
        // matching the existing manager's behavior; their drives are not forcibly removed.
        for (auto& session : sessions) {
            if (session.event) CloseHandle(session.event);
            if (session.process) CloseHandle(session.process);
        }
        sessions.clear();
        event->accept();
    }

private:
    std::filesystem::path appDir, projectDir;
    std::vector<savlink::trust::TrustedPeer> peers;
    std::vector<MountSession> sessions;
    QTimer* pollTimer{};
    QListWidget* deviceList{};
    QLabel* selectedName{};
    QLabel* selectedId{};
    QLabel* selectedFingerprint{};
    QLabel* pairedCount{};
    QLabel* mountedCount{};
    QLabel* statusLabel{};
    QLineEdit* renameEdit{};
    QComboBox* driveBox{};
    QPushButton* mountButton{};
    QStackedWidget* pages{};
    QPushButton* overviewNav{};
    QPushButton* devicesNav{};
    QPushButton* sharesNav{};
    QPushButton* settingsNav{};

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

    void buildUi() {
        setStyleSheet(R"(
            QMainWindow,QWidget { background:#0B1019;color:#E9EEF7;font-family:"Segoe UI";font-size:14px; }
            QFrame#sidebar { background:#0E1521;border-right:1px solid #202B3B; }
            QFrame#card { background:#141E2C;border:1px solid #223047;border-radius:14px; }
            QLabel#muted { color:#93A4BC;font-size:13px; }
            QLabel#eyebrow { color:#7F93AE;font-size:11px;font-weight:700;letter-spacing:1px; }
            QPushButton#navButton { text-align:left;padding:0 15px;border:0;border-radius:9px;color:#9AAAC0;background:transparent;font-weight:600; }
            QPushButton#navButton:hover { background:#172438;color:#EAF1FC; }
            QPushButton#navButton:checked { background:#1C3150;color:#8DBBFF;border:1px solid #294A73; }
            QPushButton#primaryButton { background:#397FE8;border:1px solid #4C8FF5;border-radius:9px;color:white;font-weight:700;padding:0 16px; }
            QPushButton#primaryButton:hover { background:#4A8CF0; }
            QPushButton#secondaryButton { background:#1B293B;border:1px solid #2B3D56;border-radius:9px;color:#DCE6F5;font-weight:600;padding:0 16px; }
            QPushButton#secondaryButton:hover { background:#24364D; }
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
        auto* brandMark = new QLabel(QStringLiteral("S"));
        brandMark->setAlignment(Qt::AlignCenter);
        brandMark->setFixedSize(38, 38);
        brandMark->setStyleSheet(QStringLiteral("background:#397FE8;border-radius:11px;color:white;font-size:21px;font-weight:800;"));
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
        auto* foot = new QLabel(QStringLiteral("SAVLINK  •  WINDOWS"));
        foot->setObjectName(QStringLiteral("eyebrow"));
        side->addWidget(foot);

        pages = new QStackedWidget;
        pages->addWidget(buildOverviewPage());
        pages->addWidget(makePlaceholder(QStringLiteral("Devices"),
            QStringLiteral("Manage devices paired with this computer."),
            QStringLiteral("The paired-device manager is available on the Overview page. First-time discovery and pairing approval are being integrated as a separate secure workflow.")));
        pages->addWidget(makePlaceholder(QStringLiteral("Shared folders"),
            QStringLiteral("Choose which folders this PC makes available to trusted devices."),
            QStringLiteral("The authenticated sharing engine exists, but the desktop app does not yet own its start/stop lifecycle. This screen will become the folder manager in the next integration milestone.")));
        pages->addWidget(makePlaceholder(QStringLiteral("Settings"),
            QStringLiteral("SavLink preferences and connection behavior."),
            QStringLiteral("Startup behavior, background supervision, remembered mount recovery and installer-managed permissions are not enabled yet. No Windows startup or firewall settings have been changed.")));

        rootLayout->addWidget(sidebar);
        rootLayout->addWidget(pages, 1);
        setCentralWidget(root);
        statusBar()->showMessage(QStringLiteral("Ready • Trusted devices are stored locally on this PC"));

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
        auto* renameLabel = new QLabel(QStringLiteral("DEVICE NAME"));
        renameLabel->setObjectName(QStringLiteral("eyebrow"));
        detail->addWidget(renameLabel);
        renameEdit = new QLineEdit;
        renameEdit->setPlaceholderText(QStringLiteral("e.g. Bedroom-PC"));
        detail->addWidget(renameEdit);
        auto* rename = actionButton(QStringLiteral("Save device name"));
        detail->addWidget(rename);
        connect(rename, &QPushButton::clicked, this, [this] { renameSelected(); });
        detail->addSpacing(8);
        auto* driveLabel = new QLabel(QStringLiteral("EXPLORER DRIVE"));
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

    void setStatus(const QString& message) {
        statusBar()->showMessage(message);
    }

    void refreshPeers() {
        const QString previous = activeId();
        peers = savlink::trust::list_trusted_peers();
        deviceList->clear();
        int restore = -1;
        for (size_t i = 0; i < peers.size(); ++i) {
            const auto& peer = peers[i];
            auto* item = new QListWidgetItem;
            const QString name = displayName(peer);
            const int running = sessionIndex(peer.device_id);
            const QString state = running >= 0
                ? QStringLiteral("CONNECTED  •  %1").arg(QString::fromStdWString(sessions[static_cast<size_t>(running)].drive))
                : QStringLiteral("PAIRED  •  READY TO CONNECT");
            item->setText(name + QStringLiteral("\n") + state);
            item->setSizeHint(QSize(180, 68));
            deviceList->addItem(item);
            if (QString::fromStdString(peer.device_id) == previous) restore = static_cast<int>(i);
        }
        if (!peers.empty()) deviceList->setCurrentRow(restore >= 0 ? restore : 0);
        else {
            selectedName->setText(QStringLiteral("No device selected"));
            selectedId->setText(QStringLiteral("No trusted devices yet. Pair a device to get started."));
            selectedFingerprint->clear();
            renameEdit->clear();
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
        selectedId->setText(QStringLiteral("Device ID  •  %1").arg(QString::fromStdString(peer.device_id)));
        selectedFingerprint->setText(QStringLiteral("SHA-256  •  %1").arg(QString::fromStdString(peer.fingerprint)));
        renameEdit->setText(peer.name.rfind("peer-", 0) == 0 ? QString() : QString::fromStdString(peer.name));
        const QString drive = suggestedDrive(peer.device_id);
        const int driveIndex = driveBox->findText(drive);
        if (driveIndex >= 0) driveBox->setCurrentIndex(driveIndex);
        const bool mounted = sessionIndex(peer.device_id) >= 0;
        mountButton->setEnabled(!peer.public_key_hex.empty());
        mountButton->setText(mounted ? QStringLiteral("Unmount drive") : QStringLiteral("Mount in File Explorer"));
    }

    void renameSelected() {
        const int row = deviceList->currentRow();
        if (row < 0 || row >= static_cast<int>(peers.size())) {
            setStatus(QStringLiteral("Select a device before renaming it."));
            return;
        }
        const QString name = renameEdit->text().trimmed();
        if (name.isEmpty() || name.size() > 64) {
            setStatus(QStringLiteral("Device names must contain 1–64 characters."));
            return;
        }
        for (const QChar ch : name) {
            if (!(ch.isLetterOrNumber() || ch == QLatin1Char('-') || ch == QLatin1Char('_'))) {
                setStatus(QStringLiteral("Use letters, numbers, hyphens or underscores."));
                return;
            }
        }
        auto& peer = peers[static_cast<size_t>(row)];
        try {
            savlink::trust::trust_peer(peer.device_id, peer.fingerprint,
                peer.public_key_hex, name.toStdString());
            refreshPeers();
            setStatus(QStringLiteral("Device name saved."));
        } catch (const std::exception&) {
            setStatus(QStringLiteral("Could not save the device name."));
        }
    }

    void mountSelected() {
        const int row = deviceList->currentRow();
        if (row < 0 || row >= static_cast<int>(peers.size())) {
            setStatus(QStringLiteral("Select a paired device first."));
            return;
        }
        const auto peer = peers[static_cast<size_t>(row)];
        const int existing = sessionIndex(peer.device_id);
        if (existing >= 0) {
            auto& session = sessions[static_cast<size_t>(existing)];
            if (session.event && SetEvent(session.event)) {
                session.unmount_requested_at = GetTickCount64();
                session.unmount_warned = false;
                setStatus(QStringLiteral("Unmount requested. Waiting for open files and operations to finish…"));
            } else setStatus(QStringLiteral("Could not signal the mount worker."));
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
                setStatus(QStringLiteral("No free SavLink drive letter is available (S:–Z:)."));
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
            if (WaitForSingleObject(it->process, 0) == WAIT_OBJECT_0) {
                DWORD exitCode = 0;
                GetExitCodeProcess(it->process, &exitCode);
                CloseHandle(it->process);
                if (it->event) CloseHandle(it->event);
                it = sessions.erase(it);
                changed = true;
                setStatus(exitCode == ERROR_SUCCESS
                    ? QStringLiteral("Drive disconnected. Windows has released the mount.")
                    : QStringLiteral("A mount worker stopped. Check its savlink-<drive>.log for details."));
                continue;
            }
            constexpr ULONGLONG graceMs = 12000;
            if (it->unmount_requested_at && !it->unmount_warned &&
                now - it->unmount_requested_at >= graceMs) {
                it->unmount_warned = true;
                if (TerminateProcess(it->process, ERROR_TIMEOUT))
                    setStatus(QStringLiteral("Unmount exceeded 12 seconds. The isolated worker was stopped; active transfers may be interrupted."));
                else
                    setStatus(QStringLiteral("Unmount is taking longer than expected. Still monitoring the worker."));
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
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("SavLink"));
    app.setOrganizationName(QStringLiteral("SavLink"));
    SavLinkWindow window;
    window.show();
    return app.exec();
}
