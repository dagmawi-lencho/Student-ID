import mongoose from 'mongoose';

const IdRecordSchema = new mongoose.Schema({
	_id: { type: String, required: true }, // code16
	id: { type: String, required: true }, // Student ID number
	name: { type: String, required: true },
	sex: { type: String, required: true },
	grade: { type: String, required: true },
	age: { type: String, required: true },
	phone: { type: String, required: false },
	notes: { type: String, required: false },
	deletedAt: { type: Date, required: false },
	codeVersion: { type: String, required: true, default: 'V1' },
	createdAt: { type: Date, default: Date.now }
}, {
	versionKey: false
});

IdRecordSchema.index({ createdAt: -1 });
IdRecordSchema.index({ name: 1 });
IdRecordSchema.index({ id: 1 });
IdRecordSchema.index({ grade: 1 });
IdRecordSchema.index({ deletedAt: 1 });

export default mongoose.model('IdRecord', IdRecordSchema);


