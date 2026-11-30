CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -pedantic
TARGET = user_management
SOURCE = user_management.c

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCE)

clean:
	rm -f $(TARGET)

run: $(TARGET)
	./$(TARGET)

zip: clean
	zip -r NguyenHuuHoangHaiAnh_20226010_HW1.zip *.c *.txt Makefile

.PHONY: all clean run zip
