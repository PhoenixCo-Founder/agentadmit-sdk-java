package smoke;

import com.agentadmit.RequireScope;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@SpringBootApplication
public class SmokeApp {

    public static void main(String[] args) {
        SpringApplication.run(SmokeApp.class, args);
    }

    @RestController
    static class OrdersController {

        @GetMapping("/orders")
        @RequireScope("read:orders")
        public String read() {
            return "ok";
        }

        @GetMapping("/orders/write")
        @RequireScope("write:orders")
        public String write() {
            return "ok";
        }
    }
}
