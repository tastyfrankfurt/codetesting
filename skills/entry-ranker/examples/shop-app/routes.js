const express = require("express");
const Orders = require("./orders");
const adminRouter = require("./admin");

const routes = (app, db) => {
    const orders = new Orders(db);
    const requireLogin = orders.requireLoginMiddleware;

    app.get("/", orders.home);
    app.post("/quote", orders.quote);
    app.get("/orders/:orderId", requireLogin, orders.showOrder);
    app.post("/orders", requireLogin, orders.placeOrder);
    app.get("/go", (req, res) => {
        return res.redirect(req.query.next);
    });
    /*
    app.post("/quote", requireLogin, orders.quote);
    */
    app.use("/admin", adminRouter);
};

module.exports = routes;
