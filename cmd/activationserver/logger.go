package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

type Logger struct {
	debugLogger *log.Logger
	infoLogger  *log.Logger
	warnLogger  *log.Logger
	errorLogger *log.Logger
	writer      io.Writer
}

func NewLogger(logPath string) (*Logger, error) {
	// Create logs directory if it doesn't exist
	dir := filepath.Dir(logPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create log directory: %v", err)
	}

	// Open log file with append mode
	file, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file: %v", err)
	}

	// Create multi-writer for console and file
	writer := io.MultiWriter(os.Stdout, file)

	return &Logger{
		debugLogger: log.New(writer, "DEBUG: ", log.Ldate|log.Ltime),
		infoLogger:  log.New(writer, "INFO: ", log.Ldate|log.Ltime),
		warnLogger:  log.New(writer, "WARN: ", log.Ldate|log.Ltime),
		errorLogger: log.New(writer, "ERROR: ", log.Ldate|log.Ltime),
		writer:      writer,
	}, nil
}

func (l *Logger) Debug(format string, v ...interface{}) {
	l.log(l.debugLogger, format, v...)
}

func (l *Logger) Info(format string, v ...interface{}) {
	l.log(l.infoLogger, format, v...)
}

func (l *Logger) Warn(format string, v ...interface{}) {
	l.log(l.warnLogger, format, v...)
}

func (l *Logger) Error(format string, v ...interface{}) {
	l.log(l.errorLogger, format, v...)
}

func (l *Logger) Fatal(format string, v ...interface{}) {
	l.log(l.errorLogger, format, v...)
	os.Exit(1)
}

func (l *Logger) log(logger *log.Logger, format string, v ...interface{}) {
	// Get caller information
	_, file, line, ok := runtime.Caller(2)
	if !ok {
		file = "unknown"
		line = 0
	}

	// Format message with timestamp, file location, and line number
	msg := fmt.Sprintf(
		"%s:%d: %s",
		filepath.Base(file),
		line,
		fmt.Sprintf(format, v...),
	)

	logger.Output(2, msg)
}

func (l *Logger) WithRequestID(requestID string) *Logger {
	return &Logger{
		debugLogger: log.New(l.writer, fmt.Sprintf("DEBUG [%s]: ", requestID), log.Ldate|log.Ltime),
		infoLogger:  log.New(l.writer, fmt.Sprintf("INFO [%s]: ", requestID), log.Ldate|log.Ltime),
		warnLogger:  log.New(l.writer, fmt.Sprintf("WARN [%s]: ", requestID), log.Ldate|log.Ltime),
		errorLogger: log.New(l.writer, fmt.Sprintf("ERROR [%s]: ", requestID), log.Ldate|log.Ltime),
		writer:      l.writer,
	}
}

func (l *Logger) WithTimestamp() *Logger {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	return &Logger{
		debugLogger: log.New(l.writer, fmt.Sprintf("DEBUG [%s]: ", timestamp), log.Ldate|log.Ltime),
		infoLogger:  log.New(l.writer, fmt.Sprintf("INFO [%s]: ", timestamp), log.Ldate|log.Ltime),
		warnLogger:  log.New(l.writer, fmt.Sprintf("WARN [%s]: ", timestamp), log.Ldate|log.Ltime),
		errorLogger: log.New(l.writer, fmt.Sprintf("ERROR [%s]: ", timestamp), log.Ldate|log.Ltime),
		writer:      l.writer,
	}
}
