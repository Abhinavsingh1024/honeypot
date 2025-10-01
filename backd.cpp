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
#include<fstream>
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
    AttackType type;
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
    int requestthreshold = 10;    // Number of requests to trigger DOS detection
    int thresholdwindow = 5;      // Time window in seconds
};
vector<AttackLog> attacklogs;
HoneypotConfig config;
static size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb;
}
static map<string, time_t> blockedIP;

// bool detectSqlInjection(const string& payload) {
//     // Convert to uppercase for case-insensitive check
//     string upperPayload;
//     transform(payload.begin(), payload.end(), back_inserter(upperPayload), ::toupper);
    
//     for (const auto& keyword : config.sqlkeywords) {
//         if (upperPayload.find(keyword) != string::npos) {
//             cout << "Found SQL keyword in payload: " << keyword << endl;
//             return true;
//         }
//     }
//     // Additional heuristic checks
//     if (payload.find('\'') != string::npos || 
//         payload.find('"') != string::npos ||
//         payload.find("--") != string::npos ||
//         payload.find("/*") != string::npos) {
//         cout << "Found suspicious characters in payload" << endl;
//         return true;
//     }
//     return false;
// }
void sendToApi(const AttackLog& log) {
    CURL* curl;
    CURLcode res;
    string readBuffer;
    curl = curl_easy_init();
    if(curl) {
        Json::Value root;
        root["ip"] = log.ip;
        root["type"] = static_cast<int>(log.type);
        root["timestamp"] = (Json::Int64)log.timestamp;
        root["details"] = log.details.substr(0, 500); // Limit details length
        Json::StreamWriterBuilder builder;
        string jsonData = Json::writeString(builder, root);
        struct curl_slist* headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        headers = curl_slist_append(headers, "Accept: application/json");
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 2L);
        curl_easy_setopt(curl, CURLOPT_URL, config.apiurl.c_str());
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonData.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, jsonData.length());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        res = curl_easy_perform(curl);
        long response_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
        if(res != CURLE_OK || response_code != 201) {
            lock_guard<mutex> guard(logmutex);
            cerr << "API request failed. Code: " << response_code 
                 << ", Error: " << (res != CURLE_OK ? curl_easy_strerror(res) : readBuffer) << endl;
            // Fallback: Log to local file if API fails
            ofstream logfile("honeypot_fallback.log", ios::app);
            if(logfile.is_open()) {
                logfile << "[" << time(nullptr) << "] " << log.ip << " - " 
                        << static_cast<int>(log.type) << " - " << log.details << endl;
                logfile.close();
            }
        }

        curl_easy_cleanup(curl);
        curl_slist_free_all(headers);
    }
}
// void detectDosAttack(const string& clientIP) {
//     static map<string, vector<time_t>> requestTimestamps;
//     time_t now = time(nullptr);
    
//     // Check if IP is already blocked
//     if (blockedIP.find(clientIP) != blockedIP.end()) {
//         // Check if block has expired (e.g., 1 hour block)
//         if (difftime(now, blockedIP[clientIP]) > 3600) {
//             blockedIP.erase(clientIP);
//         } else {
//             return; // Already blocked
//         }
//     }

//     lock_guard<mutex> guard(logmutex);
    
//     // Remove old timestamps
//     requestTimestamps[clientIP].erase(
//         remove_if(requestTimestamps[clientIP].begin(), 
//                  requestTimestamps[clientIP].end(),
//                  [now](time_t t) { 
//                      return difftime(now, t) > config.thresholdwindow; 
//                  }),
//         requestTimestamps[clientIP].end()
//     );
    
//     // Add current request
//     requestTimestamps[clientIP].push_back(now);
    
//     // Check threshold
//     if (requestTimestamps[clientIP].size() >= config.requestthreshold) {
//         blockedIP[clientIP] = now;
        
//         AttackLog log;
//         log.ip = clientIP;
//         log.type = AttackType::DDOS;
//         log.timestamp = now;
//         log.details = "DOS attack detected: " + 
//                      to_string(requestTimestamps[clientIP].size()) + 
//                      " requests in " + to_string(config.thresholdwindow) + 
//                      " seconds";
        
//         attacklogs.push_back(log);
//         sendToApi(log);
//     }
// }
int countRecentAttacks(const string& ip, AttackType type) 
{
    time_t now = time(nullptr);
    int count = 0;
    
    lock_guard<mutex> guard(logmutex);
    for (const auto& log : attacklogs) {
        if (log.ip == ip && 
            log.type == type &&  // Only works if log.type is AttackType
            difftime(now, log.timestamp) < 300) {
            count++;
        }
    }
    return count + 1; // +1 for current attack
}
bool detectSqlInjection(const string& payload) 
{
    // Case-insensitive check
    string upperPayload;
    transform(payload.begin(), payload.end(), back_inserter(upperPayload), ::toupper);
    
    // Common SQLi patterns (expanded list)
    vector<string> patterns = {
        "' OR '1'='1", "--", "/*", "*/", 
        "UNION SELECT", "DROP TABLE", "1=1", 
        "EXEC(", "XP_", "WAITFOR DELAY",
        "BENCHMARK(", "SLEEP(", "IF(",
        "SELECT * FROM", "INFORMATION_SCHEMA",
        "PG_SLEEP(", "AND 1=CONVERT"
    };
    
    // Check for each pattern
    for (const auto& pattern : patterns) {
        if (upperPayload.find(pattern) != string::npos) {
            return true;
        }
    }
    
    // Check for suspicious character sequences
    return (payload.find("'") != string::npos && 
           (payload.find("=") != string::npos || 
            payload.find("OR") != string::npos));
}
void detectDosAttack(const string& clientIP) 
{
    static map<string, vector<time_t>> requestTimestamps;
    time_t now = time(nullptr);
    
    // Count requests in time window
    lock_guard<mutex> guard(logmutex);
    requestTimestamps[clientIP].erase(
        remove_if(requestTimestamps[clientIP].begin(), 
                 requestTimestamps[clientIP].end(),
                 [now](time_t t) { return difftime(now, t) > config.thresholdwindow; }),
        requestTimestamps[clientIP].end()
    );
    
    // Log every threshold breach (not just the first)
    if (requestTimestamps[clientIP].size() >= config.requestthreshold) 
    {
        AttackLog ddosLog;
        ddosLog.ip = clientIP;
        ddosLog.type = AttackType::DDOS;
        ddosLog.timestamp = now;
        ddosLog.details = "DDoS burst #" + 
                         to_string(countRecentAttacks(clientIP, AttackType::DDOS)) + 
                         ": " + to_string(requestTimestamps[clientIP].size()) + 
                         " requests in " + to_string(config.thresholdwindow) + "s";
        
        attacklogs.push_back(ddosLog);
        blockedIP[clientIP] = now; // Block after logging
        sendToApi(ddosLog);
    }
    
    // Always record the request
    requestTimestamps[clientIP].push_back(now);
}

// Updated handleConnection function
// Updated handleConnection function
void handleConnection(int clientSocket, const string& clientIP) 
{
    char buffer[4096];
    int bytesReceived = recv(clientSocket, buffer, sizeof(buffer), 0);
    
    if(bytesReceived > 0) 
    {
        string request(buffer, bytesReceived);
        time_t now = time(nullptr);
        
        // 1. Always track DDoS attempts
        detectDosAttack(clientIP);
        
        // 2. Check for SQL injection if not blocked
        if (blockedIP.find(clientIP) == blockedIP.end()) 
        {
            // Enhanced SQL injection detection
            if (detectSqlInjection(request) && request.find("/login") != string::npos)
            {
                AttackLog sqlLog;
                sqlLog.ip = clientIP;
                sqlLog.type = AttackType::SQL_INJECTION;
                sqlLog.timestamp = now;
                int attemptNum = countRecentAttacks(clientIP, AttackType::SQL_INJECTION);
string details = "SQLi attempt #" + to_string(attemptNum) + ": " + request.substr(0, 100);
sqlLog.details = details;
                
                {
                    lock_guard<mutex> guard(logmutex);
                    attacklogs.push_back(sqlLog);
                }
                sendToApi(sqlLog);
            }
        }
        
        // Send response
        string response = blockedIP.find(clientIP) != blockedIP.end() ?
                         "HTTP/1.1 403 Forbidden\r\n\r\n" :
                         "HTTP/1.1 200 OK\r\n\r\n";
        send(clientSocket, response.c_str(), response.size(), 0);
    }
    close(clientSocket);
}

// New helper function to count recent attacks


// Updated detectDosAttack function


// Enhanced SQL injection detection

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
            if(clientSocket >= 0) 
            {
                string clientIP = inet_ntoa(clientAddr.sin_addr);
                AttackLog log;
                log.ip=clientIP;
                log.type=AttackType::PORT_SCAN;
                log.timestamp=time(nullptr);
                log.details="Port scan detected on port "+to_string(config.monitorports[i]);
                {
                    lock_guard<mutex> guard(logmutex);
                    attacklogs.push_back(log);
                }
                cout<<endl<< "Port scan detected on port "<< to_string(config.monitorports[i])<<endl;
                cout << "Received request from " << clientIP <<endl;
                cout << "Added to local logs. Total logs: " << attacklogs.size() << endl;
                sendToApi(log);
                close(clientSocket);
            }
        }
        // Small delay to prevent CPU overuse
        this_thread::sleep_for(chrono::milliseconds(100));
    }
    // Cleanup (unreachable in current design)
    for(int sock : sockets) 
    {
        if(sock >= 0)close(sock);
    }
}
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
int main() 
{
    // Initialize configuration with defaults
HoneypotConfig config;
    // Optionally load config from file or environment variables here
    curl_global_init(CURL_GLOBAL_DEFAULT);
    thread honeypotThread(runHoneypotServer);
        thread portScannerThread(portScannerMonitor);
    cout<< "Honeypot system started:" <<endl;
     cout<< "- Main honeypot on port " <<config.port<<endl;
cout<< "- Monitoring ports: ";
    for (int port : config.monitorports) {
        cout<<port<< " ";
    }
    cout<< endl;
    cout<< "- Reporting to API: " <<config.apiurl<<endl;
honeypotThread.join();
    portScannerThread.join();
     curl_global_cleanup();
    return 0;
}