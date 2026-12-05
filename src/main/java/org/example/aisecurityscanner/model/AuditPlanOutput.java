package org.example.aisecurityscanner.model;

import java.io.Serializable;
import java.util.List;

public record AuditPlanOutput(List<AuditTask> tasks) implements Serializable {}
