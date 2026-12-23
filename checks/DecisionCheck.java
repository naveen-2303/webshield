import com.webshield.common.enums.*;
import com.webshield.gateway.detection.*;
import java.util.List;

public class DecisionCheck {
    public static void main(String[] args) {
        // No Spring lifecycle or JDBC calls. Exercise the initial in-memory thresholds.
        var service = new DecisionService(new DetectionRuleService(null));
        check(service, 24, false, SecurityAction.ALLOW);
        check(service, 25, false, SecurityAction.FLAG);
        check(service, 64, true, SecurityAction.FLAG);
        check(service, 65, true, SecurityAction.BLOCK);
        check(service, 65, false, SecurityAction.FLAG);
        System.out.println("5 decision checks passed");
    }

    static void check(DecisionService service, int score, boolean detected, SecurityAction expected) {
        var report = new DetectionReport(detected, false, List.of(), List.of());
        var risk = new RiskAssessment(score, RiskLevel.LOW, List.of());
        var actual = service.decide(risk, report);
        if (actual != expected) throw new AssertionError(score + " expected " + expected + " got " + actual);
    }
}
