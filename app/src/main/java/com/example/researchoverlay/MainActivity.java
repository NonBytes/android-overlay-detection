package com.example.researchoverlay;

import static android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED;
import static android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.InputDevice;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import com.example.researchoverlay.databinding.ActivityMainBinding;

import java.util.List;

import kotlinx.coroutines.MainCoroutineDispatcher;

public class MainActivity extends AppCompatActivity {

    private static final int REQUEST_OVERLAY_PERMISSION = 251;
    private ActivityMainBinding binding;
    private boolean toggleOverlays = false;

    @Override
    protected void attachBaseContext(Context newBase) {
        super.attachBaseContext(LocaleHelper.onAttach(newBase));
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        // #===========================#
        // #     Overlay Detection     #
        // #===========================#
        ViewGroup view = findViewById(R.id.main_view);
        TextView secureText = findViewById(R.id.sample_text);
        TextView statusText = findViewById(R.id.textView);

        // language toggle
        ImageButton languageButton = findViewById(R.id.btnLanguage);
        languageButton.setImageResource(LocaleHelper.getLanguage(this).equals("th") ? R.drawable.ic_flag_gb : R.drawable.ic_flag_th);
        languageButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String next = LocaleHelper.getLanguage(MainActivity.this).equals("th") ? "en" : "th";
                LocaleHelper.setLocale(MainActivity.this, next);
                recreate();
            }
        });

        // protect buttons
        Button secureButtonView = findViewById(R.id.secureButton);
        Button secureFilterButton = findViewById(R.id.secureFilterButton);
        Button xmlObscureButton = findViewById(R.id.xmlObscureButton);
        Button obscureButton = findViewById(R.id.obscureButton);
        Button partialObscureButton = findViewById(R.id.partialObscureButton);
        Button containerProtectedButton = findViewById(R.id.containerProtectedButton);

        // Filter obscured touches (might have undefined behavior on API 31+)
        secureFilterButton.setFilterTouchesWhenObscured(true);

        // These buttons have no other reaction on tap, so without this they look
        // completely unresponsive when the touch actually gets through (not blocked).
        wireTapFeedback(secureButtonView, R.string.secure_button_label);
        wireTapFeedback(secureFilterButton, R.string.secure_filter_button_label);
        wireTapFeedback(xmlObscureButton, R.string.xml_obscure_button_label);
        wireTapFeedback(containerProtectedButton, R.string.container_protected_button_label);

        // detect FLAG_WINDOW_IS_OBSCURED
        obscureButton.setOnTouchListener(new View.OnTouchListener() {
            public boolean onTouch(View v, MotionEvent event) {
                int flags = event.getFlags();
                // FLAG_WINDOW_IS_PARTIALLY_OBSCURED somehow works at API 26+
                Boolean theBadTouch = ((flags & FLAG_WINDOW_IS_OBSCURED) != 0);

                if (theBadTouch)
                {
                    statusText.setText(getString(R.string.status_obscured_detected, flags));
                    TestLogger.log(MainActivity.this, "FLAG_WINDOW_IS_OBSCURED detected (flags: " + flags + ")");
                    // do not consume
                    return true;
                }
                return false;
            }
        });

        partialObscureButton.setOnTouchListener(new View.OnTouchListener() {
            public boolean onTouch(View v, MotionEvent event) {
                int flags = event.getFlags();
                Boolean theBadTouch = ((flags & FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0);

                if (theBadTouch)
                {
                    statusText.setText(getString(R.string.status_partial_obscured_detected, flags));
                    TestLogger.log(MainActivity.this, "FLAG_WINDOW_IS_PARTIALLY_OBSCURED detected (flags: " + flags + ")");
                    // do not consume
                    return true;
                }
                return false;
            }
        });

        // activate buttons
        Button toggleOverlayButton = (Button)findViewById(R.id.btnOverlay);
        toggleOverlayButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startOverlayService();
            }
        });

        Button detectOverlayButton = (Button)findViewById(R.id.btnDetect);
        detectOverlayButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v)
            {
                // NOTE: Can only be used on API 31 and higher!
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    // toggle all non-system overlays
                    toggleOverlays = !toggleOverlays;
                    MainActivity.this.getWindow().setHideOverlayWindows(toggleOverlays);
                    statusText.setText(!toggleOverlays ? getString(R.string.status_hiding_overlays) : getString(R.string.status_showing_overlays));
                    TestLogger.log(MainActivity.this, "Hide non-system overlays: " + (toggleOverlays ? "ON" : "OFF"));
                } else {
                    statusText.setText(getString(R.string.status_api_unsupported));
                }
                // Do not forget to set HIDE_OVERLAY_WINDOWS permission in AndroidManifest.xml
            }
        });

        Button viewLogButton = findViewById(R.id.btnViewLog);
        viewLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showLogDialog();
            }
        });
    }

    private void wireTapFeedback(Button button, final int labelResId) {
        final TextView statusText = findViewById(R.id.textView);
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String label = getString(labelResId);
                statusText.setText(getString(R.string.status_tap_registered, label));
                TestLogger.log(MainActivity.this, label + ": tap registered (not blocked)");
            }
        });
    }

    private void showLogDialog() {
        final String logContent = TestLogger.readAll(this);
        String displayText = logContent.isEmpty() ? getString(R.string.log_empty) : logContent;

        new AlertDialog.Builder(this)
                .setTitle(R.string.log_dialog_title)
                .setMessage(displayText)
                .setPositiveButton(R.string.btn_share, new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface dialog, int which) {
                        Intent shareIntent = new Intent(Intent.ACTION_SEND);
                        shareIntent.setType("text/plain");
                        shareIntent.putExtra(Intent.EXTRA_TEXT, logContent);
                        startActivity(Intent.createChooser(shareIntent, getString(R.string.log_share_title)));
                    }
                })
                .setNegativeButton(R.string.btn_clear_log, new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface dialog, int which) {
                        TestLogger.clear(MainActivity.this);
                        Toast.makeText(MainActivity.this, R.string.log_cleared, Toast.LENGTH_SHORT).show();
                    }
                })
                .setNeutralButton(R.string.btn_close, null)
                .show();
    }

    private void startOverlayService() {
        // Ckeck permissions and request here if needed
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            // Check if the SYSTEM_ALERT_WINDOW permission is granted
            if (!Settings.canDrawOverlays(this)) {
                // Request the permission
                Intent intent = new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        Uri.parse("package:" + getPackageName()));
                startActivityForResult(intent, REQUEST_OVERLAY_PERMISSION);
            } else {
                // Permission is granted, start the OverlayService
                toggleOverlay();
            }
        } else {
            // Permission is granted automatically for API 23+
            toggleOverlay();
        }
    }

    private void toggleOverlay()
    {
        Intent overlayIntent = new Intent(this, OverlayService.class);
        if (!OverlayService.isRunning)
        {
            startService(overlayIntent);
        } else {
            stopService(overlayIntent);
        }
    }
}
