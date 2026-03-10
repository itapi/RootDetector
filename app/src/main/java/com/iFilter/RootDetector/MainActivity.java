package com.iFilter.RootDetector;

import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;

import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {

    private RecyclerView rvResults;
    private TextView tvRootStatus;
    private TextView tvSummary;
    private ImageView ivRootStatus;
    private MaterialButton btnRescan;
    private MaterialButton btnSave;

    private List<CheckResult> lastResults;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private final ActivityResultLauncher<Intent> saveFileLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                    Uri uri = result.getData().getData();
                    if (uri != null) {
                        writeResultsToUri(uri);
                    }
                }
            });

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        rvResults = findViewById(R.id.rvResults);
        tvRootStatus = findViewById(R.id.tvRootStatus);
        tvSummary = findViewById(R.id.tvSummary);
        ivRootStatus = findViewById(R.id.ivRootStatus);
        btnRescan = findViewById(R.id.btnRescan);
        btnSave = findViewById(R.id.btnSave);

        rvResults.setLayoutManager(new LinearLayoutManager(this));

        btnRescan.setOnClickListener(v -> runChecks());
        btnSave.setOnClickListener(v -> saveResults());
        btnSave.setEnabled(false);

        runChecks();
    }

    private void runChecks() {
        tvRootStatus.setText("Scanning...");
        tvSummary.setText("Running root detection checks");
        ivRootStatus.setColorFilter(Color.WHITE);
        btnRescan.setEnabled(false);
        btnSave.setEnabled(false);

        executor.execute(() -> {
            List<CheckResult> results = new ArrayList<>();

            // === JAVA CHECKS ===
            results.add(new CheckResult("Build Tags (test-keys)",
                    RootChecker.checkTestKeys(), CheckResult.Category.JAVA));

            results.add(new CheckResult("SU Binary Exists",
                    RootChecker.checkSuBinaryExists(), CheckResult.Category.JAVA));

            results.add(new CheckResult("SU in PATH Directories",
                    RootChecker.checkSuExistsInPath(), CheckResult.Category.JAVA));

            results.add(new CheckResult("SU via 'which' Command",
                    RootChecker.checkForSuWhichCommand(), CheckResult.Category.JAVA));

            results.add(new CheckResult("SU via /system/bin/which",
                    RootChecker.checkForSuWhichSystemBin(), CheckResult.Category.JAVA));

            results.add(new CheckResult("SU via /system/xbin/which",
                    RootChecker.checkForSuWhichSystemXbin(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Busybox Binary",
                    RootChecker.checkForBusybox(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Dangerous System Properties",
                    RootChecker.checkDangerousProps(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Root Management Apps",
                    RootChecker.checkRootManagementApps(this), CheckResult.Category.JAVA));

            results.add(new CheckResult("Root Cloaking Apps",
                    RootChecker.checkRootCloakingApps(this), CheckResult.Category.JAVA));

            results.add(new CheckResult("Dangerous Apps Installed",
                    RootChecker.checkDangerousApps(this), CheckResult.Category.JAVA));

            results.add(new CheckResult("OTA Certs Missing",
                    RootChecker.checkOTACertsNotPresent(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Writable System Paths",
                    RootChecker.checkWritableSystemPaths(), CheckResult.Category.JAVA));

            results.add(new CheckResult("RW System Mount",
                    RootChecker.checkRWSystemMount(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Hook Framework Indicators",
                    RootChecker.checkHookIndicators(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Magisk Files",
                    RootChecker.checkMagiskFiles(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Superuser APK",
                    RootChecker.checkSuperuserApk(), CheckResult.Category.JAVA));

            // === XPOSED / LSPOSED INJECTION CHECKS (Java) ===
            results.add(new CheckResult("Xposed in Stack Trace",
                    RootChecker.checkXposedInStackTrace(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Xposed Classes Loaded",
                    RootChecker.checkXposedClassesLoaded(), CheckResult.Category.JAVA));

            results.add(new CheckResult("XposedBridge Field Access",
                    RootChecker.checkXposedBridgeField(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Xposed ClassLoader Chain",
                    RootChecker.checkClassLoaderForXposed(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Method Hooking Artifacts",
                    RootChecker.checkMethodHooking(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Xposed System Properties",
                    RootChecker.checkXposedSystemProperties(), CheckResult.Category.JAVA));

            results.add(new CheckResult("LSPosed Manager App",
                    RootChecker.checkLSPosedManagerInstalled(this), CheckResult.Category.JAVA));

            results.add(new CheckResult("/proc/self/maps Xposed",
                    RootChecker.checkProcMapsForXposed(), CheckResult.Category.JAVA));

            results.add(new CheckResult("Riru/Zygisk Module Files",
                    RootChecker.checkRiruZygiskFiles(), CheckResult.Category.JAVA));

            // === NATIVE CHECKS ===
            NativeRootChecker nativeChecker = new NativeRootChecker();
            if (nativeChecker.isNativeLoaded()) {
                results.add(new CheckResult("Native: SU Binary",
                        nativeChecker.checkSuBinary(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Magisk Indicators",
                        nativeChecker.checkMagiskNative(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Build Tags (test-keys)",
                        nativeChecker.checkBuildTags(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Dangerous Props",
                        nativeChecker.checkDangerousProps(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Writable System Paths",
                        nativeChecker.checkWritablePaths(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Hooking Frameworks",
                        nativeChecker.checkHooksNative(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: RW /system Mount",
                        nativeChecker.checkRWSystem(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: SELinux Permissive",
                        nativeChecker.checkSELinuxPermissive(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Xposed in /proc/maps",
                        nativeChecker.checkXposedInMaps(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Riru/Zygisk Files",
                        nativeChecker.checkRiruZygiskNative(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: Xposed Shared Libs",
                        nativeChecker.checkXposedSharedLibs(), CheckResult.Category.NATIVE));

                results.add(new CheckResult("Native: TracerPid (Debugger)",
                        nativeChecker.checkTracerPid(), CheckResult.Category.NATIVE));
            } else {
                results.add(new CheckResult("Native Library Load",
                        true, CheckResult.Category.NATIVE));
            }

            // Count detections
            int detected = 0;
            for (CheckResult r : results) {
                if (r.isDetected()) detected++;
            }
            final int detectedCount = detected;
            final int total = results.size();

            mainHandler.post(() -> {
                lastResults = results;
                CheckResultAdapter adapter = new CheckResultAdapter(results);
                rvResults.setAdapter(adapter);

                if (detectedCount > 0) {
                    tvRootStatus.setText("ROOT DETECTED");
                    tvSummary.setText(detectedCount + " of " + total + " checks triggered");
                    ivRootStatus.setColorFilter(Color.parseColor("#FFCDD2"));
                    findViewById(R.id.header).setBackgroundColor(Color.parseColor("#D32F2F"));
                } else {
                    tvRootStatus.setText("NO ROOT DETECTED");
                    tvSummary.setText("All " + total + " checks passed clean");
                    ivRootStatus.setColorFilter(Color.WHITE);
                    findViewById(R.id.header).setBackgroundColor(Color.parseColor("#388E3C"));
                }
                btnRescan.setEnabled(true);
                btnSave.setEnabled(true);
            });
        });
    }

    private void saveResults() {
        if (lastResults == null || lastResults.isEmpty()) {
            Toast.makeText(this, "No results to save. Run a scan first.", Toast.LENGTH_SHORT).show();
            return;
        }

        String timestamp = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        String fileName = "RootDetect_" + timestamp + ".txt";

        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_TITLE, fileName);
        saveFileLauncher.launch(intent);
    }

    private void writeResultsToUri(Uri uri) {
        try (OutputStream os = getContentResolver().openOutputStream(uri)) {
            if (os == null) {
                Toast.makeText(this, "Failed to open file", Toast.LENGTH_SHORT).show();
                return;
            }

            StringBuilder sb = new StringBuilder();
            sb.append("=== RootDetect Scan Results ===\n");
            sb.append("Date: ").append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())).append("\n");
            sb.append("Device: ").append(Build.MANUFACTURER).append(" ").append(Build.MODEL).append("\n");
            sb.append("Android: ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
            sb.append("Build: ").append(Build.DISPLAY).append("\n");
            sb.append("\n");

            int detected = 0;
            for (CheckResult r : lastResults) {
                if (r.isDetected()) detected++;
            }
            sb.append("Overall: ").append(detected > 0 ? "ROOT DETECTED" : "NO ROOT DETECTED").append("\n");
            sb.append("Triggered: ").append(detected).append(" / ").append(lastResults.size()).append(" checks\n");
            sb.append("\n");

            sb.append("--- JAVA CHECKS ---\n");
            for (CheckResult r : lastResults) {
                if (r.getCategory() == CheckResult.Category.JAVA) {
                    sb.append(r.isDetected() ? "[!] " : "[OK] ");
                    sb.append(r.getName());
                    sb.append(r.isDetected() ? " -> DETECTED" : " -> Not Found");
                    sb.append("\n");
                }
            }

            sb.append("\n--- NATIVE CHECKS ---\n");
            for (CheckResult r : lastResults) {
                if (r.getCategory() == CheckResult.Category.NATIVE) {
                    sb.append(r.isDetected() ? "[!] " : "[OK] ");
                    sb.append(r.getName());
                    sb.append(r.isDetected() ? " -> DETECTED" : " -> Not Found");
                    sb.append("\n");
                }
            }

            os.write(sb.toString().getBytes());
            os.flush();
            Toast.makeText(this, "Results saved", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, "Save failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdown();
    }
}
