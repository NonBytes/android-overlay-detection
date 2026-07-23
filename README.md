<h1 align="center">Protecting Against Android Overlay Attacks</h4>

> Forked from [Guardsquare/android-overlay-detection](https://github.com/Guardsquare/android-overlay-detection).

A set of techniques to protect against overlays on Android.

## 🆕 What's different in this fork

This fork turns the original demo into a pentest tool for checking whether
third-party apps (e.g. banking apps) properly defend against tap-jacking, plus
a friendlier reference example for developers:

* **Modernized UI** — Material theming, card-based layout, rounded buttons, light/dark support
* **Thai/English localization** — in-app flag toggle (🇹🇭/🇬🇧), no need to change the device's system language
* **Full-screen, click-through test overlay** — covers the whole screen instead of a small fixed box, so it can sit over any target app's UI regardless of layout
* **Floating overlay controls** — hide/show and close buttons on the overlay itself, usable while inside another app, without switching back
* **Test log** — timestamped log of overlay toggles and detected touch events, with share/clear actions, for pentest report write-ups
* **A 6th protection example** — container/root-level `dispatchTouchEvent()` override that protects every child view with one override, instead of repeating `filterTouchesWhenObscured` per button
* **Per-button captions** — explain exactly what each protection method covers (notably: `filterTouchesWhenObscured` alone only blocks *full* obscuring, not partial)
* **Tap-registered feedback** — every button now confirms whether a tap got through or was silently blocked
* New app icon

> **Note:** Self-testing this app's own overlay against its own buttons will never show a "blocked" result — Android only sets the obscured-touch flags for overlays from a *different* app (UID). This matches the intended real-world use: overlaying this app on top of a genuinely different target app.

## 📱What is an overlay attack?

<p>
The Android overlay is a feature used by an app to appear on top of another app. 
Overlays are commonly used to display floating views such as the chat bubbles in Facebook Messenger 
or to display a temporary message or alert. 
They are often used to provide a more convenient user experience by allowing 
users to access certain features or information without leaving the app they are currently using. 
However, the benefits of this feature come with a big risk as Android overlays can, 
unfortunately, be used for malicious purposes.
</p>

<center>
<img src="https://www.guardsquare.com/hs-fs/hubfs/Blog%20assets/Blog%20internal%20images/1_attack-scenarios.png?width=800&height=468&name=1_attack-scenarios.png" alt="Attack Scenarios"/>
</center>

## 🔒 Protecting against overlay attacks

The Android application project in this repo demonstrates some ways in which you can protect against overlay attacks:

<img align="right" src=screenshot.png width="309" />

* In Android 12+ (API 32+): using "setHideOverlayWindows(true)", Android's specific defense against overlay attacks
* In Android 2+ (API 9+): multiple ways to check whether a touch event has been obscured by an overlay.

For further details, refer to the [companion blog post](https://www.guardsquare.com/blog/protecting-against-android-overlay-attacks-guardsquare).


## ✨ Building the application

The application can be built from the command line or within Android Studio:


```shell
$ ./gradlew assembleRelease
```

## ❓ How to use the application?

The application demonstrates techniques to protect against filter attacks that
you can apply to your own application. To get the most out of the example application, the code is best read
together with the [companion blog post](https://www.guardsquare.com/blog/protecting-against-android-overlay-attacks-guardsquare).

<br clear=right />

## 🤝 Contributing

Contributions, issues and feature requests are welcome.
Feel free to check the [issues](https://github.com/Guardsquare/android-overlay-detection/issues) page if you would like to contribute.

## 📝 License

Copyright (c) 2002-2023 [Guardsquare NV](https://www.guardsquare.com/).
This project is released under the [Apache 2 license](LICENSE).