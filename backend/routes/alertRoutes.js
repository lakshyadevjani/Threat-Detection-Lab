import { Router } from 'express';
import { createAlert, getAlerts, reviewAlert } from '../controllers/alertController.js';
const router=Router();
router.post('/',createAlert);
router.get('/',getAlerts);
router.patch('/:id/review',reviewAlert);
export default router;
