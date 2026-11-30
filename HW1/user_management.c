#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_USERNAME 50
#define MAX_PASSWORD 50
#define MAX_LINE 200

// Structure for user account
typedef struct User {
    char username[MAX_USERNAME];
    char password[MAX_PASSWORD];
    int status; // 1: active, 0: blocked
    int score;
    struct User* next;
} User;

// Global variables
User* head = NULL;
User* current_user = NULL;

// Khai báo các hàm
void loadUsersFromFile();   // Đọc danh sách user từ file
void saveUsersToFile();     // Lưu danh sách user vào file  
void displayMenu();         // Hiển thị menu chính
void registerUser();        // Đăng ký tài khoản mới
void signIn();              // Đăng nhập
void search();              // Tìm kiếm user theo username
void sortAndSearch();       // Sắp xếp và tìm user có điểm > 5
void addUser(char* username, char* password, int status, int score); // Thêm user vào linked list
User* findUser(char* username); // Tìm user theo username, trả về con trỏ
void freeUserList();        // Giải phóng bộ nhớ linked list
void bubbleSort();          // Sắp xếp theo điểm (tăng dần) - Bubble Sort
void binarySearch();        // Tìm và in user có điểm > 5

// Hàm main - điểm bắt đầu chương trình
int main() {
    int choice;
    
    // Load users from file at startup
    loadUsersFromFile();
    
    while (1) {
        displayMenu();
        printf("Your choice (1-4, other to quit): ");
        
        if (scanf("%d", &choice) != 1) {
            printf("Invalid input. Exiting...\n");
            break;
        }
        
        switch (choice) {
            case 1:
                registerUser();
                break;
            case 2:
                signIn();
                break;
            case 3:
                search();
                break;
            case 4:
                sortAndSearch();
                break;
            default:
                printf("Goodbye!\n");
                freeUserList();
                return 0;
        }
    }
    
    freeUserList();
    return 0;
}

// Hiển thị menu cho người dùng chọn chức năng
void displayMenu() {
    printf("\nUSER MANAGEMENT PROGRAM\n");
    printf("-----------------------------------\n");
    printf("1. Register\n");
    printf("2. Sign in\n");
    printf("3. Search\n");
    printf("4. Sort\n");
}

// Đọc dữ liệu từ file user.txt, tạo linked list các user
void loadUsersFromFile() {
    FILE* file = fopen("user.txt", "r");
    if (file == NULL) {
        printf("Warning: Cannot open user.txt file. Starting with empty user list.\n");
        return;
    }
    
    char line[MAX_LINE];
    while (fgets(line, sizeof(line), file)) {
        // Remove newline character
        line[strcspn(line, "\n")] = 0;
        
        char username[MAX_USERNAME], password[MAX_PASSWORD];
        int status, score;
        
        // Parse line: username:password:status:score
        if (sscanf(line, "%[^:]:%[^:]:%d:%d", username, password, &status, &score) == 4) {
            addUser(username, password, status, score);
        }
    }
    
    fclose(file);
}

// Ghi toàn bộ linked list ra file user.txt
void saveUsersToFile() {
    FILE* file = fopen("user.txt", "w");
    if (file == NULL) {
        printf("Error: Cannot write to user.txt file.\n");
        return;
    }
    
    User* current = head;
    while (current != NULL) {
        fprintf(file, "%s:%s:%d:%d\n", current->username, current->password, 
                current->status, current->score);
        current = current->next;
    }
    
    fclose(file);
}

// Tạo node User mới và thêm vào đầu linked list
void addUser(char* username, char* password, int status, int score) {
    User* newUser = (User*)malloc(sizeof(User));
    if (newUser == NULL) {
        printf("Error: Memory allocation failed.\n");
        return;
    }
    
    strcpy(newUser->username, username);
    strcpy(newUser->password, password);
    newUser->status = status;
    newUser->score = score;
    newUser->next = head;
    head = newUser;
}

// Duyệt linked list tìm user theo username
User* findUser(char* username) {
    User* current = head;
    while (current != NULL) {
        if (strcmp(current->username, username) == 0) {
            return current;
        }
        current = current->next;
    }
    return NULL;
}

// Đăng ký: nhập username/password, kiểm tra trùng, thêm vào list và lưu file
void registerUser() {
    char username[MAX_USERNAME], password[MAX_PASSWORD];
    int score;
    
    printf("Username: ");
    scanf("%s", username);
    
    // Check if username already exists
    if (findUser(username) != NULL) {
        printf("Account existed\n");
        return;
    }
    
    printf("Password: ");
    scanf("%s", password);
    printf("Score: ");
    scanf("%d", &score);
    
    // Add new user with active status
    addUser(username, password, 1, score);
    saveUsersToFile();
    
    printf("Successful registration\n");
}

// Đăng nhập: kiểm tra username, password. Sai 3 lần thì khóa tài khoản
void signIn() {
    char username[MAX_USERNAME], password[MAX_PASSWORD];
    int attempts = 0;
    
    printf("Username: ");
    scanf("%s", username);
    
    User* user = findUser(username);
    if (user == NULL) {
        printf("Cannot find account\n");
        return;
    }
    
    if (user->status == 0) {
        printf("Account is blocked\n");
        return;
    }
    
    while (attempts < 3) {
        printf("Password: ");
        scanf("%s", password);
        
        if (strcmp(user->password, password) == 0) {
            printf("Hello %s\n", username);
            current_user = user;
            return;
        } else {
            attempts++;
            if (attempts >= 3) {
                printf("Password is incorrect. Account is blocked\n");
                user->status = 0;
                saveUsersToFile();
            } else {
                printf("Password is incorrect\n");
            }
        }
    }
}

// Tìm kiếm: yêu cầu đăng nhập, sau đó tìm và hiển thị trạng thái user
void search() {
    char username[MAX_USERNAME];
    
    if (current_user == NULL) {
        printf("You must sign in first\n");
        return;
    }
    
    printf("Username: ");
    scanf("%s", username);
    
    User* user = findUser(username);
    if (user == NULL) {
        printf("Cannot find account\n");
        return;
    }
    
    if (user->status == 1) {
        printf("Account is active\n");
    } else {
        printf("Account is blocked\n");
    }
}

// Sắp xếp linked list theo điểm tăng dần bằng Bubble Sort (hoán đổi data)
void bubbleSort() {
    if (head == NULL) return;
    
    int swapped;
    User* ptr1;
    User* lptr = NULL;
    
    do {
        swapped = 0;
        ptr1 = head;
        
        while (ptr1->next != lptr) {
            if (ptr1->score > ptr1->next->score) {
                // Swap user data
                char tempUsername[MAX_USERNAME], tempPassword[MAX_PASSWORD];
                int tempStatus, tempScore;
                
                strcpy(tempUsername, ptr1->username);
                strcpy(tempPassword, ptr1->password);
                tempStatus = ptr1->status;
                tempScore = ptr1->score;
                
                strcpy(ptr1->username, ptr1->next->username);
                strcpy(ptr1->password, ptr1->next->password);
                ptr1->status = ptr1->next->status;
                ptr1->score = ptr1->next->score;
                
                strcpy(ptr1->next->username, tempUsername);
                strcpy(ptr1->next->password, tempPassword);
                ptr1->next->status = tempStatus;
                ptr1->next->score = tempScore;
                
                swapped = 1;
            }
            ptr1 = ptr1->next;
        }
        lptr = ptr1;
    } while (swapped);
}

// Chuyển linked list sang mảng, tìm và in user có điểm > 5
void binarySearch() {
    // Đếm số lượng user và tạo mảng con trỏ
    int count = 0;
    User* current = head;
    while (current != NULL) {
        count++;
        current = current->next;
    }
    
    if (count == 0) return;
    
    // Create array of pointers to users
    User** userArray = (User**)malloc(count * sizeof(User*));
    current = head;
    for (int i = 0; i < count; i++) {
        userArray[i] = current;
        current = current->next;
    }
    
    printf("Tìm kiếm:\n");
    
    // Find users with score > 5 using binary search approach
    for (int i = 0; i < count; i++) {
        if (userArray[i]->score > 5) {
            printf("%s:%d\n", userArray[i]->username, userArray[i]->score);
        }
    }
    
    free(userArray);
}

// Sắp xếp theo điểm, in ra, sau đó tìm user điểm > 5
void sortAndSearch() {
    printf("Sắp xếp:\n");
    
    // Sort users by score using bubble sort
    bubbleSort();
    
    // Display sorted list
    User* current = head;
    while (current != NULL) {
        printf("%s:%d\n", current->username, current->score);
        current = current->next;
    }
    
    // Binary search for users with score > 5
    binarySearch();
}

// Giải phóng toàn bộ bộ nhớ của linked list
void freeUserList() {
    User* current = head;
    while (current != NULL) {
        User* temp = current;
        current = current->next;
        free(temp);
    }
    head = NULL;
}
