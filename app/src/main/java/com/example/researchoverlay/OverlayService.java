package com.example.researchoverlay;


import androidx.annotation.Nullable;

import android.app.Service;
import android.content.Intent;
import android.graphics.PixelFormat;
import android.os.IBinder;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.WindowManager;
import android.widget.ImageButton;

public class OverlayService extends Service {

    // Lets MainActivity check whether the overlay is currently up, regardless of
    // whether it was stopped from the app or from the floating close button.
    public static volatile boolean isRunning = false;

    private WindowManager mWindowManager;
    private View mOverlayView;
    private View mControlView;

    public int onStartCommand(Intent intent, int flags, int startId) {
        mWindowManager = (WindowManager) getSystemService(WINDOW_SERVICE);

        mOverlayView = LayoutInflater.from(this).inflate(R.layout.overlay, null);

        // NOTE: Create the window with flag:
        // - TYPE_APPLICATION_OVERLAY, API 26+
        // - TYPE_TOAST, API 1+ but deprecated since API 26
        // - TYPE_SYSTEM_ALERT, API 1+ but deprecated since API 26
        // - TYPE_SYSTEM_DIALOG, API 1+
        // - TYPE_SYSTEM_OVERLAY, API 1+ but deprecated since API 26
        // - TYPE_SYSTEM_ERROR, API 1+ but deprecated since API 26
        //
        // All deprecated flags are recommended to use TYPE_APPLICATION_OVERLAY instead
        //
        // Full-screen so it covers whatever app/button is underneath, wherever it is on screen.
        WindowManager.LayoutParams scrimParams = new WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY, // API 26+
                //WindowManager.LayoutParams.TYPE_TOAST, // API 1 - 25
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN, // for tapjacking
                PixelFormat.TRANSLUCENT
        );
        mWindowManager.addView(mOverlayView, scrimParams);

        // Small floating control panel (hide/show + close) so the overlay can be
        // toggled while inside another app, without needing to come back to this one.
        // It is deliberately touchable (no FLAG_NOT_TOUCHABLE) so its buttons work.
        mControlView = LayoutInflater.from(this).inflate(R.layout.overlay_controls, null);

        WindowManager.LayoutParams controlParams = new WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
        );
        controlParams.gravity = Gravity.BOTTOM | Gravity.END;
        controlParams.x = 24;
        controlParams.y = 48;
        mWindowManager.addView(mControlView, controlParams);

        final ImageButton toggleVisibilityButton = mControlView.findViewById(R.id.btnToggleOverlayVisibility);
        toggleVisibilityButton.setOnClickListener(v -> {
            boolean isVisible = mOverlayView.getVisibility() == View.VISIBLE;
            mOverlayView.setVisibility(isVisible ? View.GONE : View.VISIBLE);
            toggleVisibilityButton.setImageResource(isVisible ? R.drawable.ic_visibility_off : R.drawable.ic_visibility);
            TestLogger.log(OverlayService.this, "Overlay visibility toggled: " + (isVisible ? "HIDDEN" : "SHOWN"));
        });

        ImageButton closeButton = mControlView.findViewById(R.id.btnCloseOverlay);
        closeButton.setOnClickListener(v -> {
            Intent openAppIntent = new Intent(OverlayService.this, MainActivity.class);
            openAppIntent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
            startActivity(openAppIntent);
            stopSelf();
        });

        isRunning = true;
        TestLogger.log(this, "Overlay STARTED (full-screen, click-through)");

        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();

        if (mOverlayView != null) {
            mWindowManager.removeView(mOverlayView);
        }
        if (mControlView != null) {
            mWindowManager.removeView(mControlView);
        }

        isRunning = false;
        TestLogger.log(this, "Overlay STOPPED");
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
