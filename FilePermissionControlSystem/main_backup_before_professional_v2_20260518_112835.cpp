#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <sstream>

enum class Role
{
    Admin,
    User,
    Guest
};

enum class Action
{
    Read,
    Write,
    Execute,
    DeleteFile
};

std::wstring RoleToString(Role role)
{
    switch (role)
    {
    case Role::Admin: return L"yönetici";
    case Role::User: return L"kullanıcı";
    case Role::Guest: return L"misafir";
    }

    return L"bilinmiyor";
}

std::wstring ActionToString(Action action)
{
    switch (action)
    {
    case Action::Read: return L"okuma";
    case Action::Write: return L"yazma";
    case Action::Execute: return L"çalıştırma";
    case Action::DeleteFile: return L"silme";
    }

    return L"bilinmiyor";
}

Action IndexToAction(int index)
{
    switch (index)
    {
    case 0: return Action::Read;
    case 1: return Action::Write;
    case 2: return Action::Execute;
    case 3: return Action::DeleteFile;
    default: return Action::Read;
    }
}

Role IndexToRole(int index)
{
    switch (index)
    {
    case 0: return Role::Admin;
    case 1: return Role::User;
    case 2: return Role::Guest;
    default: return Role::Guest;
    }
}

std::wstring CurrentTimeText()
{
    SYSTEMTIME st;
    GetLocalTime(&st);

    wchar_t buffer[64];
    wsprintfW(buffer, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);

    return buffer;
}

class User
{
private:
    std::wstring username;
    Role role;

public:
    User(const std::wstring& username, Role role)
        : username(username), role(role) {}

    std::wstring GetUsername() const
    {
        return username;
    }

    Role GetRole() const
    {
        return role;
    }

    std::wstring DisplayText() const
    {
        return username + L" (" + RoleToString(role) + L")";
    }
};

class Permission
{
private:
    bool canRead;
    bool canWrite;
    bool canExecute;
    bool canDelete;

public:
    Permission(bool read = false, bool write = false, bool execute = false, bool deleteFile = false)
        : canRead(read), canWrite(write), canExecute(execute), canDelete(deleteFile) {}

    bool Allows(Action action) const
    {
        switch (action)
        {
        case Action::Read: return canRead;
        case Action::Write: return canWrite;
        case Action::Execute: return canExecute;
        case Action::DeleteFile: return canDelete;
        }

        return false;
    }

    void Set(Action action, bool value)
    {
        switch (action)
        {
        case Action::Read: canRead = value; break;
        case Action::Write: canWrite = value; break;
        case Action::Execute: canExecute = value; break;
        case Action::DeleteFile: canDelete = value; break;
        }
    }

    std::wstring ToString() const
    {
        std::wstring text;

        text += canRead ? L"R" : L"-";
        text += canWrite ? L"W" : L"-";
        text += canExecute ? L"X" : L"-";
        text += canDelete ? L"D" : L"-";

        return text;
    }
};

class VirtualFile
{
private:
    std::wstring filename;
    std::wstring owner;
    std::map<Role, Permission> rolePermissions;

public:
    VirtualFile(const std::wstring& filename, const std::wstring& owner)
        : filename(filename), owner(owner) {}

    std::wstring GetFilename() const
    {
        return filename;
    }

    std::wstring GetOwner() const
    {
        return owner;
    }

    void SetPermission(Role role, const Permission& permission)
    {
        rolePermissions[role] = permission;
    }

    void ChangePermission(Role role, Action action, bool value)
    {
        rolePermissions[role].Set(action, value);
    }

    bool CanAccess(const User& user, Action action) const
    {
        auto found = rolePermissions.find(user.GetRole());

        if (found == rolePermissions.end())
        {
            return false;
        }

        return found->second.Allows(action);
    }

    std::wstring ListText() const
    {
        return filename + L"    sahip: " + owner;
    }

    std::wstring PermissionDetails() const
    {
        std::wstringstream ss;

        ss << L"Dosya: " << filename << L"\n";
        ss << L"Sahip: " << owner << L"\n\n";

        ss << L"İzinler:\n";
        ss << L"yönetici: " << rolePermissions.at(Role::Admin).ToString() << L"\n";
        ss << L"kullanıcı : " << rolePermissions.at(Role::User).ToString() << L"\n";
        ss << L"misafir: " << rolePermissions.at(Role::Guest).ToString() << L"\n\n";

        ss << L"R = Okuma\n";
        ss << L"W = Yazma\n";
        ss << L"X = Çalıştırma\n";
        ss << L"D = Silme\n";

        return ss.str();
    }
};

class AccessLog
{
private:
    std::wstring timeText;
    std::wstring username;
    std::wstring roleText;
    std::wstring filename;
    std::wstring actionText;
    bool allowed;
    std::wstring reason;

public:
    AccessLog(
        const std::wstring& username,
        const std::wstring& roleText,
        const std::wstring& filename,
        const std::wstring& actionText,
        bool allowed,
        const std::wstring& reason
    )
        : timeText(CurrentTimeText()),
          username(username),
          roleText(roleText),
          filename(filename),
          actionText(actionText),
          allowed(allowed),
          reason(reason) {}

    bool WasAllowed() const
    {
        return allowed;
    }

    std::wstring GetUsername() const
    {
        return username;
    }

    void UpdateReason(const std::wstring& newReason)
    {
        reason = newReason;
    }

    std::wstring ToString() const
    {
        std::wstringstream ss;

        ss << L"[" << timeText << L"] ";
        ss << username << L" (" << roleText << L") ";
        ss << L"şunu denedi: " << actionText << L" ";
        ss << filename << L" -> ";

        if (allowed)
        {
            ss << L"İZİN VERİLDİ";
        }
        else
        {
            ss << L"REDDEDİLDİ";
        }

        ss << L" | " << reason;

        return ss.str();
    }
};

class DetectionSystem
{
private:
    std::map<std::wstring, int> failedAttemptsByUser;

public:
    std::wstring Analyze(const AccessLog& log)
    {
        if (log.WasAllowed())
        {
            return L"";
        }

        failedAttemptsByUser[log.GetUsername()]++;

        if (failedAttemptsByUser[log.GetUsername()] >= 3)
        {
            return L" GÜVENLİK UYARISI: tekrarlanan yetkisiz erişim denemeleri şüpheli.";
        }

        return L"";
    }

    void Reset()
    {
        failedAttemptsByUser.clear();
    }
};

class PermissionControlSystem
{
private:
    std::vector<User> users;
    std::vector<VirtualFile> files;
    std::vector<AccessLog> logs;
    DetectionSystem detector;

public:
    PermissionControlSystem()
    {
        LoadDemoData();
    }

    void LoadDemoData()
    {
        users.clear();
        files.clear();
        logs.clear();
        detector.Reset();

        users.push_back(User(L"yönetici", Role::Admin));
        users.push_back(User(L"alice", Role::User));
        users.push_back(User(L"bob", Role::User));
        users.push_back(User(L"misafir", Role::Guest));

        VirtualFile publicFile(L"genel_notlar.txt", L"yönetici");
        publicFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        publicFile.SetPermission(Role::User, Permission(true, true, false, false));
        publicFile.SetPermission(Role::Guest, Permission(true, false, false, false));
        files.push_back(publicFile);

        VirtualFile privateFile(L"yonetici_ozel.txt", L"yönetici");
        privateFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        privateFile.SetPermission(Role::User, Permission(false, false, false, false));
        privateFile.SetPermission(Role::Guest, Permission(false, false, false, false));
        files.push_back(privateFile);

        VirtualFile reportFile(L"ogrenci_raporu.doc", L"alice");
        reportFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        reportFile.SetPermission(Role::User, Permission(true, true, false, false));
        reportFile.SetPermission(Role::Guest, Permission(false, false, false, false));
        files.push_back(reportFile);

        VirtualFile toolFile(L"guvenlik_tarayici.exe", L"yönetici");
        toolFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        toolFile.SetPermission(Role::User, Permission(true, false, true, false));
        toolFile.SetPermission(Role::Guest, Permission(false, false, false, false));
        files.push_back(toolFile);
    }

    const std::vector<User>& GetUsers() const
    {
        return users;
    }

    const std::vector<VirtualFile>& GetFiles() const
    {
        return files;
    }

    const std::vector<AccessLog>& GetLogs() const
    {
        return logs;
    }

    std::wstring TryAccess(int userIndex, int fileIndex, Action action)
    {
        if (userIndex < 0 || userIndex >= static_cast<int>(users.size()))
        {
            return L"Kullanıcı seçilmedi.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        const User& user = users[userIndex];
        const VirtualFile& file = files[fileIndex];

        bool allowed = file.CanAccess(user, action);

        std::wstring reason;

        if (allowed)
        {
            reason = L"Mevcut rol izinlerine göre erişime izin verildi.";
        }
        else
        {
            reason = L"Mevcut rol izinlerine göre erişim reddedildi.";
        }

        AccessLog log(
            user.GetUsername(),
            RoleToString(user.GetRole()),
            file.GetFilename(),
            ActionToString(action),
            allowed,
            reason
        );

        std::wstring warning = detector.Analyze(log);

        if (!warning.empty())
        {
            reason += warning;
            log.UpdateReason(reason);
        }

        logs.push_back(log);

        return log.ToString();
    }

    std::wstring GrantPermission(int actingUserIndex, int fileIndex, Role targetRole, Action action)
    {
        if (actingUserIndex < 0 || actingUserIndex >= static_cast<int>(users.size()))
        {
            return L"Geçerli kullanıcı seçilmedi.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        if (users[actingUserIndex].GetRole() != Role::Admin)
        {
            return L"Sadece yönetici izin verebilir.";
        }

        files[fileIndex].ChangePermission(targetRole, action, true);

        std::wstringstream ss;

        ss << L"Verilen izin: " << ActionToString(action)
           << L" | hedef rol: '" << RoleToString(targetRole)
           << L"' | dosya: '" << files[fileIndex].GetFilename() << L"'.";

        return ss.str();
    }

    std::wstring RevokePermission(int actingUserIndex, int fileIndex, Role targetRole, Action action)
    {
        if (actingUserIndex < 0 || actingUserIndex >= static_cast<int>(users.size()))
        {
            return L"Geçerli kullanıcı seçilmedi.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        if (users[actingUserIndex].GetRole() != Role::Admin)
        {
            return L"Sadece yönetici izni kaldırabilir.";
        }

        files[fileIndex].ChangePermission(targetRole, action, false);

        std::wstringstream ss;

        ss << L"Kaldırılan izin: " << ActionToString(action)
           << L" | hedef rol: '" << RoleToString(targetRole)
           << L"' | dosya: '" << files[fileIndex].GetFilename() << L"'.";

        return ss.str();
    }

    std::wstring GetPermissionDetails(int fileIndex) const
    {
        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        return files[fileIndex].PermissionDetails();
    }

    void ClearLogs()
    {
        logs.clear();
        detector.Reset();
    }
};

#define ID_USER_COMBO 101
#define ID_ACTION_COMBO 102
#define ID_ROLE_COMBO 103
#define ID_FILE_LIST 104
#define ID_LOG_LIST 105
#define ID_TRY_BUTTON 201
#define ID_GRANT_BUTTON 202
#define ID_REVOKE_BUTTON 203
#define ID_VIEW_BUTTON 204
#define ID_RESET_BUTTON 205
#define ID_CLEAR_LOG_BUTTON 206
#define ID_STATUS_LABEL 301

class GuiApp
{
private:
    HINSTANCE hInstance;
    HWND mainWindow;
    HWND userCombo;
    HWND actionCombo;
    HWND roleCombo;
    HWND fileList;
    HWND logList;
    HWND statusLabel;

    PermissionControlSystem system;

public:
    GuiApp(HINSTANCE hInstance)
        : hInstance(hInstance),
          mainWindow(nullptr),
          userCombo(nullptr),
          actionCombo(nullptr),
          roleCombo(nullptr),
          fileList(nullptr),
          logList(nullptr),
          statusLabel(nullptr) {}

    bool Create()
    {
        WNDCLASSW wc{};
        wc.lpfnWndProc = GuiApp::WindowProcedure;
        wc.hInstance = hInstance;
        wc.lpszClassName = L"FilePermissionControlSystemWindow";
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);

        RegisterClassW(&wc);

        mainWindow = CreateWindowExW(
            0,
            L"FilePermissionControlSystemWindow",
            L"Dosya İzin Kontrol Sistemi - OOP Güvenlik Aracı",
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            900,
            640,
            nullptr,
            nullptr,
            hInstance,
            this
        );

        return mainWindow != nullptr;
    }

    void Show(int nCmdShow)
    {
        ShowWindow(mainWindow, nCmdShow);
        UpdateWindow(mainWindow);
    }

    int Run()
    {
        MSG msg{};

        while (GetMessageW(&msg, nullptr, 0, 0))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        return static_cast<int>(msg.wParam);
    }

private:
    static LRESULT CALLBACK WindowProcedure(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
    {
        GuiApp* app = reinterpret_cast<GuiApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

        if (message == WM_NCCREATE)
        {
            CREATESTRUCTW* createStruct = reinterpret_cast<CREATESTRUCTW*>(lParam);
            app = reinterpret_cast<GuiApp*>(createStruct->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
            app->mainWindow = hwnd;
        }

        if (app)
        {
            return app->HandleMessage(hwnd, message, wParam, lParam);
        }

        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    LRESULT HandleMessage(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
    {
        switch (message)
        {
        case WM_CREATE:
            CreateControls(hwnd);
            RefreshUsers();
            RefreshFiles();
            RefreshLogs();
            SetStatus(L"Hazır. Kullanıcı, dosya ve işlem seçin.");
            return 0;

        case WM_COMMAND:
            HandleCommand(LOWORD(wParam));
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }

        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    void CreateControls(HWND hwnd)
    {
        CreateWindowW(L"STATIC", L"Geçerli Kullanıcı:", WS_VISIBLE | WS_CHILD, 20, 20, 100, 24, hwnd, nullptr, hInstance, nullptr);
        userCombo = CreateWindowW(L"COMBOBOX", nullptr, WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST, 120, 18, 200, 200, hwnd, reinterpret_cast<HMENU>(ID_USER_COMBO), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"İşlem:", WS_VISIBLE | WS_CHILD, 340, 20, 70, 24, hwnd, nullptr, hInstance, nullptr);
        actionCombo = CreateWindowW(L"COMBOBOX", nullptr, WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST, 410, 18, 160, 200, hwnd, reinterpret_cast<HMENU>(ID_ACTION_COMBO), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Hedef Rol:", WS_VISIBLE | WS_CHILD, 590, 20, 90, 24, hwnd, nullptr, hInstance, nullptr);
        roleCombo = CreateWindowW(L"COMBOBOX", nullptr, WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST, 680, 18, 160, 200, hwnd, reinterpret_cast<HMENU>(ID_ROLE_COMBO), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Sanal Dosyalar:", WS_VISIBLE | WS_CHILD, 20, 60, 150, 24, hwnd, nullptr, hInstance, nullptr);
        fileList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", nullptr, WS_VISIBLE | WS_CHILD | WS_VSCROLL | LBS_NOTIFY, 20, 85, 520, 180, hwnd, reinterpret_cast<HMENU>(ID_FILE_LIST), hInstance, nullptr);

        CreateWindowW(L"BUTTON", L"Erişimi Dene", WS_VISIBLE | WS_CHILD, 570, 85, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_TRY_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Yönetici: İzin Ver", WS_VISIBLE | WS_CHILD, 570, 125, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_GRANT_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Yönetici: İzni Kaldır", WS_VISIBLE | WS_CHILD, 570, 165, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_REVOKE_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Dosya İzinlerini Gör", WS_VISIBLE | WS_CHILD, 570, 205, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_VIEW_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Demo Veriyi Sıfırla", WS_VISIBLE | WS_CHILD, 570, 245, 130, 32, hwnd, reinterpret_cast<HMENU>(ID_RESET_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Kayıtları Temizle", WS_VISIBLE | WS_CHILD, 710, 245, 130, 32, hwnd, reinterpret_cast<HMENU>(ID_CLEAR_LOG_BUTTON), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Güvenlik Kayıtları:", WS_VISIBLE | WS_CHILD, 20, 285, 150, 24, hwnd, nullptr, hInstance, nullptr);
        logList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", nullptr, WS_VISIBLE | WS_CHILD | WS_VSCROLL | WS_HSCROLL, 20, 310, 820, 230, hwnd, reinterpret_cast<HMENU>(ID_LOG_LIST), hInstance, nullptr);

        statusLabel = CreateWindowW(L"STATIC", L"", WS_VISIBLE | WS_CHILD, 20, 555, 820, 30, hwnd, reinterpret_cast<HMENU>(ID_STATUS_LABEL), hInstance, nullptr);

        HFONT font = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

        SendMessageW(userCombo, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(actionCombo, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(roleCombo, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(fileList, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(logList, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(statusLabel, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"okuma"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"yazma"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"çalıştırma"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"silme"));
        SendMessageW(actionCombo, CB_SETCURSEL, 0, 0);

        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"yönetici"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"kullanıcı"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"misafir"));
        SendMessageW(roleCombo, CB_SETCURSEL, 2, 0);
    }

    void HandleCommand(int commandId)
    {
        switch (commandId)
        {
        case ID_TRY_BUTTON:
            OnTryAccess();
            break;

        case ID_GRANT_BUTTON:
            OnGrantPermission();
            break;

        case ID_REVOKE_BUTTON:
            OnRevokePermission();
            break;

        case ID_VIEW_BUTTON:
            OnViewPermissions();
            break;

        case ID_RESET_BUTTON:
            system.LoadDemoData();
            RefreshUsers();
            RefreshFiles();
            RefreshLogs();
            SetStatus(L"Demo veriler sıfırlandı.");
            break;

        case ID_CLEAR_LOG_BUTTON:
            system.ClearLogs();
            RefreshLogs();
            SetStatus(L"Kayıtlar temizlendi.");
            break;
        }
    }

    int SelectedUserIndex() const
    {
        return static_cast<int>(SendMessageW(userCombo, CB_GETCURSEL, 0, 0));
    }

    int SelectedActionIndex() const
    {
        return static_cast<int>(SendMessageW(actionCombo, CB_GETCURSEL, 0, 0));
    }

    int SelectedRoleIndex() const
    {
        return static_cast<int>(SendMessageW(roleCombo, CB_GETCURSEL, 0, 0));
    }

    int SelectedFileIndex() const
    {
        return static_cast<int>(SendMessageW(fileList, LB_GETCURSEL, 0, 0));
    }

    void OnTryAccess()
    {
        Action action = IndexToAction(SelectedActionIndex());

        std::wstring result = system.TryAccess(
            SelectedUserIndex(),
            SelectedFileIndex(),
            action
        );

        RefreshLogs();
        SetStatus(result);
    }

    void OnGrantPermission()
    {
        Action action = IndexToAction(SelectedActionIndex());
        Role targetRole = IndexToRole(SelectedRoleIndex());

        std::wstring result = system.GrantPermission(
            SelectedUserIndex(),
            SelectedFileIndex(),
            targetRole,
            action
        );

        RefreshFiles();
        SetStatus(result);
    }

    void OnRevokePermission()
    {
        Action action = IndexToAction(SelectedActionIndex());
        Role targetRole = IndexToRole(SelectedRoleIndex());

        std::wstring result = system.RevokePermission(
            SelectedUserIndex(),
            SelectedFileIndex(),
            targetRole,
            action
        );

        RefreshFiles();
        SetStatus(result);
    }

    void OnViewPermissions()
    {
        std::wstring details = system.GetPermissionDetails(SelectedFileIndex());

        MessageBoxW(
            mainWindow,
            details.c_str(),
            L"Dosya İzinleri",
            MB_OK | MB_ICONINFORMATION
        );
    }

    void RefreshUsers()
    {
        SendMessageW(userCombo, CB_RESETCONTENT, 0, 0);

        const auto& users = system.GetUsers();

        for (const auto& user : users)
        {
            std::wstring text = user.DisplayText();
            SendMessageW(userCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }

        SendMessageW(userCombo, CB_SETCURSEL, 0, 0);
    }

    void RefreshFiles()
    {
        int previousSelection = SelectedFileIndex();

        SendMessageW(fileList, LB_RESETCONTENT, 0, 0);

        const auto& files = system.GetFiles();

        for (const auto& file : files)
        {
            std::wstring text = file.ListText();
            SendMessageW(fileList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }

        if (!files.empty())
        {
            if (previousSelection < 0 || previousSelection >= static_cast<int>(files.size()))
            {
                previousSelection = 0;
            }

            SendMessageW(fileList, LB_SETCURSEL, previousSelection, 0);
        }
    }

    void RefreshLogs()
    {
        SendMessageW(logList, LB_RESETCONTENT, 0, 0);

        const auto& logs = system.GetLogs();

        for (const auto& log : logs)
        {
            std::wstring text = log.ToString();
            SendMessageW(logList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }

        if (!logs.empty())
        {
            SendMessageW(logList, LB_SETCURSEL, static_cast<WPARAM>(logs.size() - 1), 0);
        }
    }

    void SetStatus(const std::wstring& text)
    {
        SetWindowTextW(statusLabel, text.c_str());
    }
};

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow)
{
    GuiApp app(hInstance);

    if (!app.Create())
    {
        MessageBoxW(
            nullptr,
            L"Uygulama penceresi oluşturulamadı.",
            L"Hata",
            MB_OK | MB_ICONERROR
        );

        return 0;
    }

    app.Show(nCmdShow);

    return app.Run();
}

