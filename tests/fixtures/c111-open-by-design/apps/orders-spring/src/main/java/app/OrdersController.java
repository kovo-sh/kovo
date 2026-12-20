package app;

import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
@PreAuthorize("isAuthenticated()")
public class OrdersController {
  private final OrderStore store;
  private final OrderPolicy policy;

  public OrdersController(OrderStore store, OrderPolicy policy) {
    this.store = store;
    this.policy = policy;
  }

  @GetMapping("/fulfillment/status")
  public Map<String, Object> fulfillmentStatus() {
    return Map.of("paused", store.fulfillmentPaused());
  }

  @GetMapping("/warehouses")
  public Object warehouses(@RequestParam(required = false) String code, @AuthenticationPrincipal Account me) {
    if (code != null) return Map.of("ids", store.warehouseIdsByCode(code));
    policy.requireRole(me, "ADMIN");
    return store.warehousesWithCostCenters();
  }

  @GetMapping("/shipping-methods")
  public List<ShippingMethod> shippingMethods() {
    return store.publishedShippingMethods();
  }

  @GetMapping("/orders/{id}")
  public ResponseEntity<Order> order(@PathVariable String id, @AuthenticationPrincipal Account me) {
    Order order = store.order(id);
    if (order == null || !policy.canView(me, order)) return ResponseEntity.notFound().build();
    return ResponseEntity.ok(order);
  }

  @GetMapping("/tracking/{token}")
  public ResponseEntity<TrackingView> tracking(@PathVariable String token) {
    TrackingLink link = store.activeTrackingLink(token);
    if (link == null) return ResponseEntity.notFound().build();
    return ResponseEntity.ok(store.trackingView(link.orderId()));
  }

  @GetMapping("/refunds/pending")
  @PreAuthorize("hasAnyRole('ADMIN','SUPERVISOR')")
  public List<Refund> pendingRefunds(@AuthenticationPrincipal Account me) {
    return store.pendingRefunds(me.tenantId());
  }

  @GetMapping("/customers/{id}/addresses")
  public List<Address> addresses(@PathVariable String id, @AuthenticationPrincipal Account me) {
    return store.addressesOf(me.id());
  }

  // @PreAuthorize("hasRole('ADMIN')")
  @GetMapping("/promotions")
  public List<Promotion> promotions(@AuthenticationPrincipal Account me) {
    return store.activePromotions(me.tenantId());
  }

  @PostMapping("/refunds/{id}/approve")
  @PreAuthorize("hasAnyRole('ADMIN','SUPERVISOR')")
  public Refund approveRefund(@PathVariable String id, @AuthenticationPrincipal Account me) {
    return store.transitionRefund(me.tenantId(), id, RefundState.APPROVED);
  }

  @PostMapping("/refunds/{id}/cancel")
  public Refund cancelRefund(@PathVariable String id, @AuthenticationPrincipal Account me) {
    return store.transitionRefund(me.tenantId(), id, RefundState.CANCELLED);
  }
}
