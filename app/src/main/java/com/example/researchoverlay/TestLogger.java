package com.example.researchoverlay;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public class TestLogger {

    private static final String LOG_FILE_NAME = "overlay_test_log.txt";
    private static final SimpleDateFormat TIMESTAMP_FORMAT =
            new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);

    public static void log(Context context, String event) {
        File logFile = new File(context.getApplicationContext().getFilesDir(), LOG_FILE_NAME);
        String line = TIMESTAMP_FORMAT.format(new Date()) + " - " + event + "\n";
        try (FileOutputStream out = new FileOutputStream(logFile, true)) {
            out.write(line.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    public static String readAll(Context context) {
        File logFile = new File(context.getApplicationContext().getFilesDir(), LOG_FILE_NAME);
        if (!logFile.exists()) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new FileReader(logFile))) {
            String line;
            while ((line = reader.readLine()) != null) {
                builder.append(line).append("\n");
            }
        } catch (IOException ignored) {
        }
        return builder.toString();
    }

    public static void clear(Context context) {
        File logFile = new File(context.getApplicationContext().getFilesDir(), LOG_FILE_NAME);
        if (logFile.exists()) {
            logFile.delete();
        }
    }
}
