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
    case Role::Admin: return L"admin";
    case Role::User: return L"user";
    case Role::Guest: return L"guest";
    }

    return L"unknown";
}

std::wstring ActionToString(Action action)
{
    switch (action)
    {
    case Action::Read: return L"read";
    case Action::Write: return L"write";
    case Action::Execute: return L"execute";
    case Action::DeleteFile: return L"delete";
    }

    return L"unknown";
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
        return filename + L"    owner: " + owner;
    }

    std::wstring PermissionDetails() const
    {
        std::wstringstream ss;

        ss << L"File: " << filename << L"\n";
        ss << L"Owner: " << owner << L"\n\n";

        ss << L"Permissions:\n";
        ss << L"admin: " << rolePermissions.at(Role::Admin).ToString() << L"\n";
        ss << L"user : " << rolePermissions.at(Role::User).ToString() << L"\n";
        ss << L"guest: " << rolePermissions.at(Role::Guest).ToString() << L"\n\n";

        ss << L"R = Read\n";
        ss << L"W = Write\n";
        ss << L"X = Execute\n";
        ss << L"D = Delete\n";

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
        ss << L"tried to " << actionText << L" ";
        ss << filename << L" -> ";

        if (allowed)
        {
            ss << L"ALLOWED";
        }
        else
        {
            ss << L"DENIED";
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
            return L" SECURITY WARNING: suspicious repeated failed access attempts.";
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

        users.push_back(User(L"admin", Role::Admin));
        users.push_back(User(L"alice", Role::User));
        users.push_back(User(L"bob", Role::User));
        users.push_back(User(L"guest", Role::Guest));

        VirtualFile publicFile(L"public_notes.txt", L"admin");
        publicFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        publicFile.SetPermission(Role::User, Permission(true, true, false, false));
        publicFile.SetPermission(Role::Guest, Permission(true, false, false, false));
        files.push_back(publicFile);

        VirtualFile privateFile(L"private_admin.txt", L"admin");
        privateFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        privateFile.SetPermission(Role::User, Permission(false, false, false, false));
        privateFile.SetPermission(Role::Guest, Permission(false, false, false, false));
        files.push_back(privateFile);

        VirtualFile reportFile(L"student_report.doc", L"alice");
        reportFile.SetPermission(Role::Admin, Permission(true, true, true, true));
        reportFile.SetPermission(Role::User, Permission(true, true, false, false));
        reportFile.SetPermission(Role::Guest, Permission(false, false, false, false));
        files.push_back(reportFile);

        VirtualFile toolFile(L"security_scanner.exe", L"admin");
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
            return L"No user selected.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"No file selected.";
        }

        const User& user = users[userIndex];
        const VirtualFile& file = files[fileIndex];

        bool allowed = file.CanAccess(user, action);

        std::wstring reason;

        if (allowed)
        {
            reason = L"Access allowed by current role permissions.";
        }
        else
        {
            reason = L"Permission denied by current role permissions.";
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
            return L"No current user selected.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"No file selected.";
        }

        if (users[actingUserIndex].GetRole() != Role::Admin)
        {
            return L"Only admin can grant permissions.";
        }

        files[fileIndex].ChangePermission(targetRole, action, true);

        std::wstringstream ss;

        ss << L"Granted " << ActionToString(action)
           << L" permission to role '" << RoleToString(targetRole)
           << L"' on file '" << files[fileIndex].GetFilename() << L"'.";

        return ss.str();
    }

    std::wstring RevokePermission(int actingUserIndex, int fileIndex, Role targetRole, Action action)
    {
        if (actingUserIndex < 0 || actingUserIndex >= static_cast<int>(users.size()))
        {
            return L"No current user selected.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"No file selected.";
        }

        if (users[actingUserIndex].GetRole() != Role::Admin)
        {
            return L"Only admin can revoke permissions.";
        }

        files[fileIndex].ChangePermission(targetRole, action, false);

        std::wstringstream ss;

        ss << L"Revoked " << ActionToString(action)
           << L" permission from role '" << RoleToString(targetRole)
           << L"' on file '" << files[fileIndex].GetFilename() << L"'.";

        return ss.str();
    }

    std::wstring GetPermissionDetails(int fileIndex) const
    {
        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"No file selected.";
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
            L"File Permission Control System - OOP Security Tool",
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
            SetStatus(L"Ready. Select a user, file, and action.");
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
        CreateWindowW(L"STATIC", L"Current User:", WS_VISIBLE | WS_CHILD, 20, 20, 100, 24, hwnd, nullptr, hInstance, nullptr);
        userCombo = CreateWindowW(L"COMBOBOX", nullptr, WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST, 120, 18, 200, 200, hwnd, reinterpret_cast<HMENU>(ID_USER_COMBO), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Action:", WS_VISIBLE | WS_CHILD, 340, 20, 70, 24, hwnd, nullptr, hInstance, nullptr);
        actionCombo = CreateWindowW(L"COMBOBOX", nullptr, WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST, 410, 18, 160, 200, hwnd, reinterpret_cast<HMENU>(ID_ACTION_COMBO), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Target Role:", WS_VISIBLE | WS_CHILD, 590, 20, 90, 24, hwnd, nullptr, hInstance, nullptr);
        roleCombo = CreateWindowW(L"COMBOBOX", nullptr, WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST, 680, 18, 160, 200, hwnd, reinterpret_cast<HMENU>(ID_ROLE_COMBO), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Virtual Files:", WS_VISIBLE | WS_CHILD, 20, 60, 150, 24, hwnd, nullptr, hInstance, nullptr);
        fileList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", nullptr, WS_VISIBLE | WS_CHILD | WS_VSCROLL | LBS_NOTIFY, 20, 85, 520, 180, hwnd, reinterpret_cast<HMENU>(ID_FILE_LIST), hInstance, nullptr);

        CreateWindowW(L"BUTTON", L"Try Access", WS_VISIBLE | WS_CHILD, 570, 85, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_TRY_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Admin: Grant Permission", WS_VISIBLE | WS_CHILD, 570, 125, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_GRANT_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Admin: Revoke Permission", WS_VISIBLE | WS_CHILD, 570, 165, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_REVOKE_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"View File Permissions", WS_VISIBLE | WS_CHILD, 570, 205, 270, 32, hwnd, reinterpret_cast<HMENU>(ID_VIEW_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Reset Demo Data", WS_VISIBLE | WS_CHILD, 570, 245, 130, 32, hwnd, reinterpret_cast<HMENU>(ID_RESET_BUTTON), hInstance, nullptr);
        CreateWindowW(L"BUTTON", L"Clear Logs", WS_VISIBLE | WS_CHILD, 710, 245, 130, 32, hwnd, reinterpret_cast<HMENU>(ID_CLEAR_LOG_BUTTON), hInstance, nullptr);

        CreateWindowW(L"STATIC", L"Security Logs:", WS_VISIBLE | WS_CHILD, 20, 285, 150, 24, hwnd, nullptr, hInstance, nullptr);
        logList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", nullptr, WS_VISIBLE | WS_CHILD | WS_VSCROLL | WS_HSCROLL, 20, 310, 820, 230, hwnd, reinterpret_cast<HMENU>(ID_LOG_LIST), hInstance, nullptr);

        statusLabel = CreateWindowW(L"STATIC", L"", WS_VISIBLE | WS_CHILD, 20, 555, 820, 30, hwnd, reinterpret_cast<HMENU>(ID_STATUS_LABEL), hInstance, nullptr);

        HFONT font = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

        SendMessageW(userCombo, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(actionCombo, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(roleCombo, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(fileList, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(logList, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(statusLabel, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"read"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"write"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"execute"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"delete"));
        SendMessageW(actionCombo, CB_SETCURSEL, 0, 0);

        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"admin"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"user"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"guest"));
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
            SetStatus(L"Demo data reset.");
            break;

        case ID_CLEAR_LOG_BUTTON:
            system.ClearLogs();
            RefreshLogs();
            SetStatus(L"Logs cleared.");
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
            L"File Permissions",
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
            L"Failed to create the application window.",
            L"Error",
            MB_OK | MB_ICONERROR
        );

        return 0;
    }

    app.Show(nCmdShow);

    return app.Run();
}
