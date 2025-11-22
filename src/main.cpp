#define _WIN32_WINNT 0x0601 // Windows 7+ (for inet_pton on older MinGW)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <chrono>
#include <fstream>
#include <sstream>
#include <algorithm>

using namespace std;

struct ScanConfig {
    string target;
    int port_from = 1;
    int port_to = 1024;
    int threads = 50;
    int timeout_ms = 300;
};

bool resolve_target(const string& host, sockaddr_in &out_addr) {
    out_addr = {};
    out_addr.sin_family = AF_INET;

    // Try direct IPv4 text
    if (inet_pton(AF_INET, host.c_str(), &out_addr.sin_addr) == 1) {
        return true;
    }

    // Otherwise resolve via getaddrinfo
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    if (rc != 0 || res == nullptr) {
        if (res) freeaddrinfo(res);
        return false;
    }
    sockaddr_in *sa = (sockaddr_in*)res->ai_addr;
    out_addr.sin_addr = sa->sin_addr;
    freeaddrinfo(res);
    return true;
}

bool check_connect_timeout(const sockaddr_in &addr, int port, int timeout_ms) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;

    // Set non-blocking
    u_long mode = 1;
    if (ioctlsocket(s, FIONBIO, &mode) == SOCKET_ERROR) {
        closesocket(s);
        return false;
    }

    sockaddr_in target = addr;
    target.sin_port = htons((unsigned short)port);

    int rc = connect(s, (sockaddr*)&target, sizeof(target));
    if (rc == 0) {
        // Connected immediately
        // restore blocking (optional)
        mode = 0; ioctlsocket(s, FIONBIO, &mode);
        closesocket(s);
        return true;
    }

    // If WSAEWOULDBLOCK, wait on select for write
    fd_set wf;
    FD_ZERO(&wf);
    FD_SET(s, &wf);

    timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int sel = select(0, nullptr, &wf, nullptr, &tv); // nfds ignored on Windows
    if (sel > 0 && FD_ISSET(s, &wf)) {
        // Check SO_ERROR
        int so_error = 0;
        int len = sizeof(so_error);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&so_error, &len);
        closesocket(s);
        return so_error == 0;
    }

    // timeout or error
    closesocket(s);
    return false;
}

int main(int argc, char** argv) {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    ScanConfig cfg;
    if (argc < 2) {
        cout << "Usage: " << argv[0] << " <target> [from] [to] [threads] [timeout_ms]\n"
             << "Example: " << argv[0] << " 192.168.1.10 1 65535 200 300\n";
        return 1;
    }

    cfg.target = argv[1];
    if (argc >= 3) cfg.port_from = stoi(argv[2]);
    if (argc >= 4) cfg.port_to = stoi(argv[3]);
    if (argc >= 5) cfg.threads = stoi(argv[4]);
    if (argc >= 6) cfg.timeout_ms = stoi(argv[5]);

    if (cfg.port_from < 1) cfg.port_from = 1;
    if (cfg.port_to > 65535) cfg.port_to = 65535;
    if (cfg.port_from > cfg.port_to) swap(cfg.port_from, cfg.port_to);

    // Init Winsock
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) {
        cerr << "WSAStartup failed\n";
        return 1;
    }

    sockaddr_in target_addr;
    if (!resolve_target(cfg.target, target_addr)) {
        cerr << "Failed to resolve target: " << cfg.target << "\n";
        WSACleanup();
        return 1;
    }

    char ipbuf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &target_addr.sin_addr, ipbuf, INET_ADDRSTRLEN);
    cout << "Scanning " << cfg.target << " [" << ipbuf << "] ports " << cfg.port_from << "-" << cfg.port_to
         << " with " << cfg.threads << " threads, timeout " << cfg.timeout_ms << "ms\n";

    atomic<int> next_port{cfg.port_from};
    vector<int> open_ports;
    mutex out_mtx;

    auto worker = [&]() {
        while (true) {
            int port = next_port.fetch_add(1);
            if (port > cfg.port_to) break;

            bool open = check_connect_timeout(target_addr, port, cfg.timeout_ms);
            if (open) {
                lock_guard<mutex> lk(out_mtx);
                open_ports.push_back(port);
                cout << "[+] " << port << " open\n";
            }
        }
    };

    vector<thread> pool;
    int threads = max(1, min(cfg.threads, cfg.port_to - cfg.port_from + 1));
    for (int i = 0; i < threads; ++i) pool.emplace_back(worker);
    for (auto &t : pool) t.join();

    // Sort & print summary
    sort(open_ports.begin(), open_ports.end());
    cout << "Scan complete. " << open_ports.size() << " open ports found.\n";
    if (!open_ports.empty()) {
        cout << "Open ports: ";
        for (size_t i = 0; i < open_ports.size(); ++i) {
            if (i) cout << ", ";
            cout << open_ports[i];
        }
        cout << "\n";
    }

    // Save to JSON
    {
        ofstream ofs("scan_result.json");
        ofs << "{\n"
            << "  \"target\": \"" << cfg.target << "\",\n"
            << "  \"ip\": \"" << ipbuf << "\",\n"
            << "  \"ports\": [";
        for (size_t i = 0; i < open_ports.size(); ++i) {
            if (i) ofs << ", ";
            ofs << open_ports[i];
        }
        ofs << "]\n}\n";
        cout << "Saved results to scan_result.json\n";
    }

    WSACleanup();
    return 0;
}
