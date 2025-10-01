#include <iostream>
#include <string>
#include <vector>
#include <ctime>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <thread>
#include <mutex>
#include <curl/curl.h>
#include <jsoncpp/json/json.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <chrono>
#include <iomanip>
using namespace std;

mutex logmutex;

enum class AttackType {
    PORT_SCAN = 0,
    SQL_INJECTION = 1,
    DDOS = 2,
    UNKNOWN = 3
};

struct AttackLog {
    string ip;
    int type;  // Changed to int for consistency
    time_t timestamp;
    string details;
};

struct HoneypotConfig {
    int port = 5000;
    string apiurl = "http://localhost:5001/api/logs";
    vector<int> monitorports = {21, 22, 23, 80, 443, 3306, 3389};
    vector<string> sqlkeywords = {
        "SELECT", "INSERT", "DELETE", "UPDATE", 
        "DROP", "--", "/*", "1=1", "UNION",
        "OR 1=1", "EXEC", "TRUNCATE", "SHUTDOWN"
    };
    int requestthreshold = 10;
    int thresholdwindow = 5;
};

vector<AttackLog> attacklogs;
HoneypotConfig config;
static map<string, time_t> blockedIP;

static size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb;
}

bool detectSqlInjection(const string& payload) {
    string upperPayload;
    transform(payload.begin(), payload.end(), back_inserter(upperPayload), ::toupper);
    
    for (const auto& keyword : config.sqlkeywords) {
        if (upperPayload.find(keyword) != string::npos) {
            cout << "[SQLi] Detected keyword: " << keyword << endl;
            return true;
        }
    }
    
    if (payload.find('\'') != string::npos || 
        payload.find('"') != string::npos ||
        payload.find("--") != string::npos ||
        payload.find("/*") != string::npos) {
        cout << "[SQLi] Detected suspicious characters" << endl;
        return true;
    }
    return false;
}

void sendToApi(const AttackLog& log) {
    CURL* curl = curl_easy_init();
    if(curl) {
        Json::Value root;
        root["ip"] = log.ip;
        root["type"] = log.type;
        root["timestamp"] = (Json::Int64)log.timestamp;
        root["details"] = log.details.substr(0, 500);

        Json::StreamWriterBuilder builder;
        string jsonData = Json::writeString(builder, root);
        
        struct curl_slist* headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        
        curl_easy_setopt(curl, CURLOPT_URL, config.apiurl.c_str());
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonData.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        
        string readBuffer;
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        
        CURLcode res = curl_easy_perform(curl);
        if(res != CURLE_OK) {
            cerr << "API Error: " << curl_easy_strerror(res) << endl;
        }
        
        curl_easy_cleanup(curl);
        curl_slist_free_all(headers);
    }
}

int countRecentAttacks(const string& ip, AttackType type) {
    time_t now = time(nullptr);
    int count = 0;
    int typeInt = static_cast<int>(type);
    
    lock_guard<mutex> guard(logmutex);
    for (const auto& log : attacklogs) {
        if (log.ip == ip && 
            log.type == typeInt &&
            difftime(now, log.timestamp) < 300) {
            count++;
        }
    }
    return count;
}

// Updated detectDosAttack function
void detectDosAttack(const string& clientIP) {
    static map<string, vector<time_t>> requestTimestamps;
    time_t now = time(nullptr);
    
    // Clean old timestamps (outside lock for better performance)
    vector<time_t> currentTimestamps;
    {
        lock_guard<mutex> guard(logmutex);
        requestTimestamps[clientIP].erase(
            remove_if(requestTimestamps[clientIP].begin(),
                     requestTimestamps[clientIP].end(),
                     [now](time_t t) {
                         return difftime(now, t) > config.thresholdwindow;
                     }),
            requestTimestamps[clientIP].end()
        );
        
        // Add current request
        requestTimestamps[clientIP].push_back(now);
        currentTimestamps = requestTimestamps[clientIP];
    }

    // Check threshold and log
    if (currentTimestamps.size() >= config.requestthreshold) {
        AttackLog log;
        log.ip = clientIP;
        log.type = static_cast<int>(AttackType::DDOS);
        log.timestamp = now;
        log.details = "DDoS detected: " +
                     to_string(currentTimestamps.size()) + 
                     " requests in " + 
                     to_string(config.thresholdwindow) + "s";

        {
            lock_guard<mutex> guard(logmutex);
            attacklogs.push_back(log);
            blockedIP[clientIP] = now; // Block after logging
        }
        
        sendToApi(log);
        cout << "[DDoS] Detected from " << clientIP 
             << " (" << currentTimestamps.size() << " requests)" << endl;
    }
}

// Updated handleConnection function
void handleConnection(int clientSocket, const string& clientIP) {
    char buffer[4096];
    int bytesReceived = recv(clientSocket, buffer, sizeof(buffer), 0);
    
    if(bytesReceived > 0) {
        string request(buffer, bytesReceived);
        
        // 1. Track all requests for DDoS detection
        detectDosAttack(clientIP);
        
        // 2. Check for SQLi if not blocked
        if (blockedIP.find(clientIP) == blockedIP.end()) {
            // Check for SQLi in any request, not just /login
            if (detectSqlInjection(request)) {
                AttackLog log;
                log.ip = clientIP;
                log.type = static_cast<int>(AttackType::SQL_INJECTION);
                log.timestamp = time(nullptr);
                log.details = "SQLi detected: " + request.substr(0, 100);
                
                {
                    lock_guard<mutex> guard(logmutex);
                    attacklogs.push_back(log);
                }
                sendToApi(log);
                cout << "[SQLi] Detected from " << clientIP << " - Payload: " 
                     << request.substr(0, 100) << endl;
            }
        }
        
        // Send response
        string response = (blockedIP.find(clientIP) != blockedIP.end()) ?
                         "HTTP/1.1 403 Forbidden\r\n\r\n" :
                         "HTTP/1.1 200 OK\r\n\r\n";
        send(clientSocket, response.c_str(), response.size(), 0);
    }
    close(clientSocket);
}
void portScannerMonitor() 
{
    vector<int> sockets(config.monitorports.size());
    // Create sockets for all monitored ports
    for(size_t i=0;i<config.monitorports.size();i++) 
    {
        sockets[i] = socket(AF_INET, SOCK_STREAM, 0);
        if (sockets[i] < 0) 
        {
            cerr << "Failed to create socket for port " << config.monitorports[i] << endl;
            continue;
        }
        // Set SO_REUSEADDR to allow quick rebinding
        int opt = 1;
        setsockopt(sockets[i], SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in serverAddr;
        serverAddr.sin_family=AF_INET;
        serverAddr.sin_addr.s_addr=INADDR_ANY;
        serverAddr.sin_port=htons(config.monitorports[i]);
        if(bind(sockets[i],(struct sockaddr*)&serverAddr,sizeof(serverAddr))<0) 
        {
            cerr<<"Failed to bind port "<<config.monitorports[i]<<endl;
            close(sockets[i]);
            continue;
        }
        if(listen(sockets[i],5)<0) 
        {
            cerr<<"Failed to listen on port "<<config.monitorports[i]<<endl;
            close(sockets[i]);
            continue;
        }
        cout<<"Monitoring port "<<config.monitorports[i]<<" for scans"<<endl;
    }
    while (true) 
    {
        for (size_t i=0;i<sockets.size();i++) 
        {
            if (sockets[i] < 0) continue;
            sockaddr_in clientAddr;
            socklen_t clientLen=sizeof(clientAddr);
            int clientSocket=accept(sockets[i],(struct sockaddr*)&clientAddr,&clientLen);
            if(clientSocket >= 0) {
                string clientIP = inet_ntoa(clientAddr.sin_addr);
                AttackLog log;
                log.ip = clientIP;
                log.type = static_cast<int>(AttackType::PORT_SCAN);
                log.timestamp = time(nullptr);
                log.details = "Port scan detected on port " + to_string(config.monitorports[i]);
                
                {
                    lock_guard<mutex> guard(logmutex);
                    attacklogs.push_back(log);
                }
                
                cout << "[Port Scan] Detected from " << clientIP 
                     << " on port " << config.monitorports[i] << endl;
                cout << "Added to local logs. Total logs: " << attacklogs.size() << endl;
                
                sendToApi(log);
                close(clientSocket);
            }
        // Small delay to prevent CPU overuse
        this_thread::sleep_for(chrono::milliseconds(100));
    }
    // Cleanup (unreachable in current design)
    for(int sock : sockets) 
    {
        if(sock >= 0)close(sock);
    }
}}
   void runHoneypotServer() 
{
      int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if(serverSocket<0) 
    {
        cerr<<"Failed to create server socket"<<endl;
        return;
    }
    // Set SO_REUSEADDR to avoid "address already in use" errors
    int opt = 1;
      if(setsockopt(serverSocket,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt))) 
    {
        cerr<<"Failed to set socket options"<<endl;
        close(serverSocket);
        return;
    }
    sockaddr_in serverAddr;
serverAddr.sin_family=AF_INET;
    serverAddr.sin_addr.s_addr=INADDR_ANY;
     serverAddr.sin_port=htons(config.port);
if(bind(serverSocket,(struct sockaddr*)&serverAddr,sizeof(serverAddr))<0) 
    {
        cerr<< "Failed to bind to port "<<config.port<<endl;
        close(serverSocket);
         return;
}
    if (listen(serverSocket, 10)<0) 
    {
        cerr<<"Failed to listen on socket"<<endl;
          close(serverSocket);
        return;
    }
cout<<"Honeypot running on port "<<config.port<<endl;
    while(true) 
    {
    sockaddr_in clientAddr;
        socklen_t clientLen=sizeof(clientAddr);
         int clientSocket=accept(serverSocket,(struct sockaddr*)&clientAddr,&clientLen);
        if(clientSocket<0) 
        {
        cerr<<"Failed to accept connection"<<endl;
            continue;
        }
        string clientIP=inet_ntoa(clientAddr.sin_addr);
    cout<<"Connection from: " <<clientIP<<endl;
        // Handle each connection in a separate thread
        thread(handleConnection,clientSocket,clientIP).detach();
    }

    close(serverSocket);
}
// [Rest of your existing portScannerMonitor, runHoneypotServer, and main functions]
// ... (keep all other functions exactly as they were in your original file)

int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    
    thread honeypotThread(runHoneypotServer);
    thread portScannerThread(portScannerMonitor);
    
    cout << "Honeypot system started:" << endl;
    cout << "- Main honeypot on port " << config.port << endl;
    cout << "- Monitoring ports: ";
    for (int port : config.monitorports) {
        cout << port << " ";
    }
    cout << endl << "- Reporting to API: " << config.apiurl << endl;
    
    honeypotThread.join();
    portScannerThread.join();
    
    curl_global_cleanup();
    return 0;
}