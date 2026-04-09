#include <iostream>
#include <regex>
#include <stack>
#ifdef _WIN32
#include <windows.h>
int main();
#endif
using namespace std;

/* ================= URL PHISHING DETECTION ================= */

int checkSuspiciousPatterns(const string& url, string reasons[], int &count) {
    int score = 0;
    count = 0;

    regex ipPattern(R"(https?:\/\/\d+\.\d+\.\d+\.\d+)");
    if (regex_search(url, ipPattern)) {
        reasons[count++] = "Uses IP address instead of domain";
        score += 2;
    }

    regex badTLD(R"(\.(tk|ga|cf|gq|ml|xyz))");
    if (regex_search(url, badTLD)) {
        reasons[count++] = "Suspicious top-level domain";
        score += 2;
    }

    regex fakeBrand(R"(paypa1|g00gle|faceb00k|micr0soft)");
    if (regex_search(url, fakeBrand)) {
        reasons[count++] = "Lookalike brand detected";
        score += 3;
    }

    int dots = 0;
    for (char c : url) if (c == '.') dots++;
    if (dots > 4) {
        reasons[count++] = "Too many subdomains";
        score += 1;
    }

    regex keywords(R"(login|verify|secure|account|update|banking)");
    if (regex_search(url, keywords)) {
        reasons[count++] = "Contains phishing keywords";
        score += 1;
    }

    return score;
}

bool basicURLValidator(const string& url) {
    regex validPattern(R"(https?:\/\/[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(\/.*)?)");
    return regex_match(url, validPattern);
}

void analyzeURL() {
    string url;
    cout << "\nEnter URL: ";
    cin.ignore();
    getline(cin, url);

    if (!basicURLValidator(url)) {
        cout << "\nResult: INVALID URL (Rejected by DFA)\n";
        return;
    }

    string reasons[10];
    int count = 0;
    int score = checkSuspiciousPatterns(url, reasons, count);

    int percentage = (score * 100) / 9;

    cout << "\nURL: " << url << endl;
    cout << "--------------------------------\n";

    if (percentage >= 60)
        cout << "STATUS: PHISHING\n";
    else if (percentage >= 30)
        cout << "STATUS: SUSPICIOUS\n";
    else
        cout << "STATUS: SAFE\n";

    cout << "Risk Score: " << percentage << "%\n";

    cout << "\nReasons:\n";
    if (count == 0)
        cout << "- No suspicious patterns\n";
    else
        for (int i = 0; i < count; i++)
            cout << "- " << reasons[i] << endl;
}

/* ================= PASSWORD ANALYZER ================= */

void passwordChecker() {
    string pass;
    cout << "\nEnter password: ";
    cin.ignore();
    getline(cin, pass);

    bool upper = false, lower = false, digit = false, special = false;

    for (char c : pass) {
        if (isupper(c)) upper = true;
        else if (islower(c)) lower = true;
        else if (isdigit(c)) digit = true;
        else special = true;
    }

    int score = upper + lower + digit + special;

    cout << "\nPassword Analysis:\n";

    if (pass.length() < 8 || score <= 1)
        cout << "Strength: WEAK\n";
    else if (score == 2 || score == 3)
        cout << "Strength: MEDIUM\n";
    else
        cout << "Strength: STRONG\n";

    cout << "\nChecks passed:\n";
    cout << "- Uppercase: " << (upper ? "Yes" : "No") << endl;
    cout << "- Lowercase: " << (lower ? "Yes" : "No") << endl;
    cout << "- Digit: " << (digit ? "Yes" : "No") << endl;
    cout << "- Special char: " << (special ? "Yes" : "No") << endl;
}

/* ================= PDA (BALANCED PARENTHESES) ================= */

void checkBalanced() {
    string expr;
    cout << "\nEnter Expression: ";
    cin.ignore();
    getline(cin, expr);

    stack<char> st;

    for (char c : expr) {
        if (c == '(' || c == '{' || c == '[')
            st.push(c);
        else if (c == ')' || c == '}' || c == ']') {
            if (st.empty()) {
                cout << "Not Balanced (Rejected by PDA)\n";
                return;
            }

            char top = st.top();
            st.pop();

            if ((c == ')' && top != '(') ||
                (c == '}' && top != '{') ||
                (c == ']' && top != '[')) {
                cout << "Not Balanced (Rejected by PDA)\n";
                return;
            }
        }
    }

    if (st.empty())
        cout << "Balanced (Accepted by PDA)\n";
    else
        cout << "Not Balanced (Rejected by PDA)\n";
}

/* ================= NFA → DFA (BITMASK) ================= */

void nfaToDfa() {

    int n, m;
    cout << "\nEnter number of NFA states (max 10): ";
    cin >> n;

    cout << "Enter alphabet size: ";
    cin >> m;

    char alphabet[10];
    cout << "Enter alphabet symbols:\n";
    for (int i = 0; i < m; i++)
        cin >> alphabet[i];

    int nfa[10][10][10] = {0};

    cout << "\nEnter transitions:\n";
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < m; j++) {

            int count;
            cout << "Number of transitions from q" << i 
                 << " on " << alphabet[j] << ": ";
            cin >> count;

            for (int k = 0; k < count; k++) {
                int next;
                cin >> next;
                nfa[i][j][next] = 1;
            }
        }
    }

    int start;
    cout << "Enter start state (number): ";
    cin >> start;

    int finalCount;
    cout << "Enter number of final states: ";
    cin >> finalCount;

    int finalStates[10] = {0};
    cout << "Enter final states:\n";
    for (int i = 0; i < finalCount; i++) {
        int f;
        cin >> f;
        finalStates[f] = 1;
    }

    int visited[1024] = {0};
    int queue[1024];
    int front = 0, rear = 0;

    int startMask = (1 << start);
    queue[rear++] = startMask;
    visited[startMask] = 1;

    cout << "\nDFA Transition Table:\n";

    while (front < rear) {

        int currentMask = queue[front++];

        cout << "State { ";
        for (int i = 0; i < n; i++)
            if (currentMask & (1 << i))
                cout << "q" << i << " ";
        cout << "}";

        for (int j = 0; j < m; j++) {

            int newMask = 0;

            for (int i = 0; i < n; i++) {
                if (currentMask & (1 << i)) {
                    for (int k = 0; k < n; k++) {
                        if (nfa[i][j][k])
                            newMask |= (1 << k);
                    }
                }
            }

            cout << " --" << alphabet[j] << "--> { ";
            for (int i = 0; i < n; i++)
                if (newMask & (1 << i))
                    cout << "q" << i << " ";
            cout << "}";

            if (!visited[newMask]) {
                visited[newMask] = 1;
                queue[rear++] = newMask;
            }
        }

        cout << endl;
    }

    cout << "\nDFA Final States:\n";
    for (int mask = 0; mask < 1024; mask++) {
        if (visited[mask]) {
            for (int i = 0; i < n; i++) {
                if ((mask & (1 << i)) && finalStates[i]) {
                    cout << "{ ";
                    for (int k = 0; k < n; k++)
                        if (mask & (1 << k))
                            cout << "q" << k << " ";
                    cout << "}\n";
                    break;
                }
            }
        }
    }
}

#ifdef _WIN32
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    return main();
}
#endif

/* ================= MAIN MENU ================= */

int main() {
    int choice;

    do {
        cout << "\n===== TOC CYBERSECURITY TOOLKIT =====\n";
        cout << "1. URL Phishing Detection\n";
        cout << "2. Password Strength Checker\n";
        cout << "3. Balanced Parentheses (PDA)\n";
        cout << "4. NFA to DFA Conversion\n";
        cout << "5. Exit\n";
        cout << "Enter choice: ";
        cin >> choice;

        switch (choice) {
            case 1: analyzeURL(); break;
            case 2: passwordChecker(); break;
            case 3: checkBalanced(); break;
            case 4: nfaToDfa(); break;
            case 5: cout << "Exiting...\n"; break;
            default: cout << "Invalid choice!\n";
        }

    } while (choice != 5);

    return 0;
}