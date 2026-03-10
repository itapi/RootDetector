package com.iFilter.RootDetector;

public class CheckResult {
    public enum Category { JAVA, NATIVE }

    private final String name;
    private final boolean detected;
    private final Category category;

    public CheckResult(String name, boolean detected, Category category) {
        this.name = name;
        this.detected = detected;
        this.category = category;
    }

    public String getName() { return name; }
    public boolean isDetected() { return detected; }
    public Category getCategory() { return category; }
}
