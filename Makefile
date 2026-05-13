CC      = gcc
CFLAGS  = -Wall -g -Iinclude 

BIN_DIR = bin
BIN     = $(BIN_DIR)/main.out

MAIN_SRC = main.c
MAIN_OBJ = obj/main.o

FUNC_SRC = 170877_Harsh_Take_Away_Tasks_T006/src/function.c
FUNC_OBJ = 170877_Harsh_Take_Away_Tasks_T006/obj/function.o


all:$(BIN)

$(BIN): $(MAIN_OBJ) $(FUNC_OBJ)
	$(CC) $(MAIN_OBJ) $(FUNC_OBJ) -o $(BIN) -lcrypto

$(MAIN_OBJ): $(MAIN_SRC) Makefile
	$(CC) $(CFLAGS) -c $< -o $@

$(FUNC_OBJ): $(FUNC_SRC) Makefile
	$(CC) $(CFLAGS) -c $< -o $@

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

clean:
	rm -f $(FUNC_OBJ) $(MAIN_OBJ) $(BIN)

.PHONY: all clean
