package app;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;

@Component
public class OrderPolicy {
  public boolean canView(Account me, Order order) {
    if (order.tenantId().equals(me.tenantId())) return true;
    return order.delegates().contains(me.id());
  }

  public void requireRole(Account me, String role) {
    if (!me.roles().contains(role)) throw new AccessDeniedException("forbidden");
  }
}
