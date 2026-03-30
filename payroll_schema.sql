-- Payroll extension for acpres_db
-- Compatible with existing schema (users, permissions, presence)

CREATE TABLE IF NOT EXISTS payroll_cutoffs (
  id_payroll VARCHAR(80) NOT NULL,
  id_user VARCHAR(50) NOT NULL,
  period_year SMALLINT NOT NULL,
  period_month TINYINT NOT NULL,
  period_start DATE NOT NULL,
  period_end DATE NOT NULL,
  total_days_month INT NOT NULL DEFAULT 0,
  hari_kerja INT NOT NULL DEFAULT 0,
  cuti_days INT NOT NULL DEFAULT 0,
  sakit_days INT NOT NULL DEFAULT 0,
  izin_days INT NOT NULL DEFAULT 0,
  libur_days INT NOT NULL DEFAULT 0,
  alpha_days INT NOT NULL DEFAULT 0,
  base_salary_snapshot DECIMAL(14,2) NOT NULL DEFAULT 0,
  salary_adjustment DECIMAL(14,2) NOT NULL DEFAULT 0,
  base_salary_used DECIMAL(14,2) NOT NULL DEFAULT 0,
  salary_75_component DECIMAL(14,2) NOT NULL DEFAULT 0,
  allowance_25_component DECIMAL(14,2) NOT NULL DEFAULT 0,
  gross_salary DECIMAL(14,2) NOT NULL DEFAULT 0,
  formula_version VARCHAR(20) NOT NULL DEFAULT 'v1',
  status ENUM('draft','finalized','paid') NOT NULL DEFAULT 'draft',
  generated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id_payroll),
  UNIQUE KEY uq_user_period (id_user, period_year, period_month),
  KEY idx_period (period_year, period_month),
  CONSTRAINT fk_payroll_user FOREIGN KEY (id_user) REFERENCES users(id_user)
    ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS salary_adjustments (
  id_adjustment VARCHAR(80) NOT NULL,
  id_user VARCHAR(50) NOT NULL,
  period_year SMALLINT NOT NULL,
  period_month TINYINT NOT NULL,
  adjustment_amount DECIMAL(14,2) NOT NULL DEFAULT 0,
  note VARCHAR(255) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id_adjustment),
  UNIQUE KEY uq_salary_adj_user_period (id_user, period_year, period_month),
  KEY idx_salary_adj_period (period_year, period_month),
  CONSTRAINT fk_salary_adj_user FOREIGN KEY (id_user) REFERENCES users(id_user)
    ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Example adjustment for a specific period
-- INSERT INTO salary_adjustments (id_adjustment, id_user, period_year, period_month, adjustment_amount, note)
-- VALUES ('ADJ_202603_A0002', 'A0002', 2026, 3, 500000, 'Penyesuaian khusus Maret')
-- ON DUPLICATE KEY UPDATE adjustment_amount=VALUES(adjustment_amount), note=VALUES(note);
