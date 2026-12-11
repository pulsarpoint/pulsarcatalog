ALTER TABLE products
    ADD COLUMN delivery TEXT NOT NULL DEFAULT 'self_hosted'
        CHECK (delivery IN ('self_hosted', 'managed_service', 'hybrid', 'web_tech', 'protocol'));
