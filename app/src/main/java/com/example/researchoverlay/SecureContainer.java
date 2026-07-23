package com.example.researchoverlay;

import static android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED;
import static android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED;

import android.content.Context;
import android.util.AttributeSet;
import android.view.MotionEvent;
import android.widget.FrameLayout;

public class SecureContainer extends FrameLayout {

    public SecureContainer(Context context) {
        super(context);
    }

    public SecureContainer(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public SecureContainer(Context context, AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
    }

    // One override here protects every child view inside this container,
    // instead of setting filterTouchesWhenObscured on each of them individually.
    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        return onFilterTouchEventForSecurity(event) && super.dispatchTouchEvent(event);
    }

    @Override
    public boolean onFilterTouchEventForSecurity(MotionEvent event) {
        int flags = event.getFlags();
        Boolean badTouch = (((flags & FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0)
                || ((flags & FLAG_WINDOW_IS_OBSCURED) != 0));

        if (badTouch)
        {
            // consume touch event to block touch for the whole subtree
            return false;
        }
        return super.onFilterTouchEventForSecurity(event);
    }
}
