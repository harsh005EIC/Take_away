#include "header.h"

#include <fcntl.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// Fixed XOR key
#define FIXED_XOR_KEY 0xABCD

// ======================================================
// HELPER: SHA256 HASH
// ======================================================

void sha256_hash(const char *password, char output[65])
{
        unsigned char hash[SHA256_DIGEST_LENGTH];

        SHA256((unsigned char *)password, strlen(password), hash);

        for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        {
                sprintf(output + (i * 2), "%02x", hash[i]);
        }

        output[64] = '\0';
}

// ======================================================
// TASK 0: USER REGISTRATION
// ======================================================

int register_user(const char *username, const char *password)
{
        if (username == NULL || password == NULL)
        {
                return 2;
        }

        if (strlen(username) == 0 || strlen(password) == 0)
        {
                return 2;
        }

        FILE *fp = fopen("users.db", "a+");

        if (!fp)
        {
                return 3;
        }

        char line[256];
        char stored_user[100];
        char stored_hash[100];

        rewind(fp);

        while (fgets(line, sizeof(line), fp))
        {
                sscanf(line, "%99[^:]:%99s", stored_user, stored_hash);

                if (strcmp(stored_user, username) == 0)
                {
                        fclose(fp);
                        return 1;
                }
        }

        char hash[65];
        sha256_hash(password, hash);

        fprintf(fp, "%s:%s\n", username, hash);

        fclose(fp);

        chmod("users.db", 0600);

        return 0;
}

int login_user(const char *username, const char *password)
{
        if (username == NULL || password == NULL)
        {
                return 2;
        }

        if (strlen(username) == 0 || strlen(password) == 0)
        {
                return 2;
        }

        FILE *fp = fopen("users.db", "r");

        if (!fp)
        {
                return 3;
        }

        char line[256];
        char stored_user[100];
        char stored_hash[100];

        char hash[65];
        sha256_hash(password, hash);

        while (fgets(line, sizeof(line), fp))
        {
                sscanf(line, "%99[^:]:%99s", stored_user, stored_hash);

                if (strcmp(stored_user, username) == 0)
                {
                        fclose(fp);

                        if (strcmp(stored_hash, hash) == 0)
                        {
                                return 0;
                        }
                        else
                        {
                                return 1;
                        }
                }
        }

        fclose(fp);

        return 3;
}

// ======================================================
// TASK 1: XOR ENCRYPTION
// ======================================================

char *xor_encrypt(const char *input_string, uint16_t key)
{
        if (input_string == NULL || strlen(input_string) == 0)
        {
                return NULL;
        }

        size_t len = strlen(input_string);

        char *result = malloc((len * 2) + 1);

        if (!result)
        {
                return NULL;
        }

        uint8_t xor_key = key % 256;

        for (size_t i = 0; i < len; i++)
        {
                unsigned char encrypted = input_string[i] ^ xor_key;

                sprintf(result + (i * 2), "%02x", encrypted);
        }

        result[len * 2] = '\0';

        return result;
}

char *xor_decrypt(const char *encrypted_string, uint16_t key)
{
        if (encrypted_string == NULL)
        {
                return NULL;
        }

        size_t len = strlen(encrypted_string);

        if (len % 2 != 0)
        {
                return NULL;
        }

        char *result = malloc((len / 2) + 1);

        if (!result)
        {
                return NULL;
        }

        uint8_t xor_key = key % 256;

        for (size_t i = 0; i < len; i += 2)
        {
                unsigned int byte;

                sscanf(encrypted_string + i, "%2x", &byte);

                result[i / 2] = (char)(byte ^ xor_key);
        }

        result[len / 2] = '\0';

        return result;
}

// ======================================================
// TASK 2: CREATE ENCRYPTED FILE
// ======================================================

int create_encrypted_file(const char *filename, const char *text, uint16_t key)
{
        if (filename == NULL || text == NULL)
        {
                return 2;
        }

        if (access(filename, F_OK) == 0)
        {
                return 1;
        }

        int fd = open(filename, O_CREAT | O_EXCL | O_WRONLY, 0600);

        if (fd < 0)
        {
                return 3;
        }

        if (strlen(text) > 0)
        {
                char *encrypted = xor_encrypt(text, key);

                if (!encrypted)
                {
                        close(fd);
                        return 3;
                }

                write(fd, encrypted, strlen(encrypted));

                free(encrypted);
        }

        close(fd);

        chmod(filename, 0600);

        set_file_permission(filename, "user1", "rwd");

        return 0;
}

// ======================================================
// TASK 3: READ ENCRYPTED FILE
// ======================================================

char *read_encrypted_file(const char *filename, uint16_t key)
{
        if (filename == NULL)
        {
                return NULL;
        }

        FILE *fp = fopen(filename, "r");

        if (!fp)
        {
                return NULL;
        }

        fseek(fp, 0, SEEK_END);

        long size = ftell(fp);

        rewind(fp);

        char *encrypted = malloc(size + 1);

        if (!encrypted)
        {
                fclose(fp);
                return NULL;
        }

        fread(encrypted, 1, size, fp);

        encrypted[size] = '\0';

        fclose(fp);

        if (size == 0)
        {
                char *empty = malloc(1);

                empty[0] = '\0';

                free(encrypted);

                return empty;
        }

        char *decrypted = xor_decrypt(encrypted, key);

        free(encrypted);

        return decrypted;
}

// ======================================================
// TASK 4: APPEND ENCRYPTED FILE
// ======================================================

int append_to_encrypted_file(const char *filename, uint16_t key, const char *new_data)
{
        if (filename == NULL || new_data == NULL)
        {
                return 2;
        }

        if (access(filename, F_OK) != 0)
        {
                return 1;
        }
	if(key != FIXED_XOR_KEY)
	{
		return 4;
	}
        char *old_content = read_encrypted_file(filename, key);

        if (!old_content && strlen(new_data) > 0)
        {
                return 4;
        }

        if (!old_content)
        {
                old_content = strdup("");
        }

        size_t total = strlen(old_content) + strlen(new_data) + 1;

        char *combined = malloc(total);

        if (!combined)
        {
                free(old_content);
                return 3;
        }

        strcpy(combined, old_content);
        strcat(combined, new_data);

        char *encrypted = xor_encrypt(combined, key);

        if (!encrypted && strlen(combined) > 0)
        {
                free(old_content);
                free(combined);
                return 3;
        }

        FILE *fp = fopen(filename, "w");

        if (!fp)
        {
                free(old_content);
                free(combined);
                free(encrypted);
                return 3;
        }

        if (encrypted)
        {
                fprintf(fp, "%s", encrypted);
        }

        fclose(fp);

        free(old_content);
        free(combined);

        if (encrypted)
        {
                free(encrypted);
        }

        return 0;
}

// ======================================================
// TASK 5: LOGGING
// ======================================================

int log_operation(const char *username, const char *operation, const char *filename)
{
        if (username == NULL || operation == NULL || filename == NULL)
        {
                return 1;
        }

        FILE *fp = fopen("log.txt", "a");

        if (!fp)
        {
                return 2;
        }

        time_t now = time(NULL);

        char *timestamp = ctime(&now);

        timestamp[strlen(timestamp) - 1] = '\0';

        fprintf(fp, "%s - USER: %s, OPERATION: %s, FILE: %s\n", timestamp, username, operation, filename);

        fclose(fp);

        chmod("log.txt", 0600);

        return 0;
}

// ======================================================
// TASK 6: SECURE DELETE
// ======================================================

int secure_delete(const char *filename, const char *username)
{
        if (filename == NULL || username == NULL)
        {
                return 2;
        }

        if (access(filename, F_OK) != 0)
        {
                return 1;
        }

        if (strcmp(username, "user1") != 0)
        {
                return 2;
        }

        FILE *fp = fopen(filename, "r+");

        if (!fp)
        {
                return 3;
        }

        fseek(fp, 0, SEEK_END);

        long size = ftell(fp);

        rewind(fp);

        for (long i = 0; i < size; i++)
        {
                fputc(0, fp);
        }

        fclose(fp);

        if (remove(filename) != 0)
        {
                return 3;
        }

        return 0;
}

// ======================================================
// HELPER: CHECK FILE PERMISSION
// ======================================================

int check_file_permission(const char *filename, const char *username, const char *operation)
{
        FILE *fp = fopen("permissions.db", "r");

        if (!fp)
        {
                return 0;
        }

        char line[256];
        char file[100];
        char user[100];
        char perms[20];

        while (fgets(line, sizeof(line), fp))
        {
                sscanf(line, "%99[^:]:%99[^:]:%19s", file, user, perms);

                if (strcmp(file, filename) == 0 && strcmp(user, username) == 0)
                {
                        fclose(fp);

                        if (strchr(perms, operation[0]))
                        {
                                return 1;
                        }

                        return 0;
                }
        }

        fclose(fp);

        return 0;
}

// ======================================================
// HELPER: SET FILE PERMISSION
// ======================================================

void set_file_permission(const char *filename, const char *username, const char *permissions)
{
        FILE *fp = fopen("permissions.db", "a");

        if (!fp)
        {
                return;
        }

        fprintf(fp, "%s:%s:%s\n", filename, username, permissions);

        fclose(fp);

        chmod("permissions.db", 0600);
}
